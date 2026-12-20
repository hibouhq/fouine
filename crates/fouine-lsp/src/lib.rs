#![forbid(unsafe_code)]

use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tree_sitter::{InputEdit, Parser, Point, Tree};

use fouine_cache::LocalCas;
use fouine_core::{
    CallableId, ContentDigest, DetMap, DetSet, RepoPath, SuppressionPolicy, SuppressionRecord,
    contains_suppression_hint, extract_suppressions, normalize_newlines,
};
use fouine_ir::{
    AstFindingCandidate, CallableSummary, ExtractionInput, LanguageFrontend, LanguageId, UnitFacts,
};
use fouine_lang_cpp::{CFrontend, CppFrontend};
use fouine_lang_csharp::CSharpFrontend;
use fouine_lang_go::GoFrontend;
use fouine_lang_java::JavaFrontend;
use fouine_lang_kotlin::KotlinFrontend;
use fouine_lang_php::PhpFrontend;
use fouine_lang_python::PythonFrontend;
use fouine_lang_ruby::RubyFrontend;
use fouine_lang_rust::RustFrontend;
use fouine_lang_shell::ShellFrontend;
use fouine_lang_ts::TypeScriptFrontend;
use fouine_rules::{CompiledRulePack, IgnoreEntry, RuleMode, apply_repo_ignores};
use fouine_scheduler::{ResourceBudget, ResourceProfile};
use fouine_taint::{
    Finding, FindingSeverity, NoopSummaryCache, SymbolGraph, TaintSolveOutput,
    compute_scc_summary_key, condense_scc_dag, match_suppression, solve_scc, solve_taint_summaries,
    solve_taint_summaries_with_jobs, stitch_findings,
};
use fouine_worker::{
    ScanConfig, is_supported_file, is_workspace_file_eligible, load_workspace_inputs_with_limits,
    read_input,
};

pub mod changes;
mod suppression_lens;

pub const FOUINE_LSP_PROTOCOL: u32 = 1;
const FOUINE_REQUESTS: &[&str] = &[
    "fouine/status",
    "fouine/findings",
    "fouine/rescan",
    "fouine/changes",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LspDiagnosticData {
    pub rule_id: String,
    pub match_based_id: String,
    pub category: String,
    pub concern: fouine_taint::Concern,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LspDiagnostic {
    pub range: LspRange,
    pub severity: u8,
    pub code: String,
    pub source: String,
    pub message: String,
    pub related_information: Vec<LspRelatedInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<LspDiagnosticData>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LspRange {
    pub start: LspPosition,
    pub end: LspPosition,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LspPosition {
    pub line: u32,
    pub character: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LspRelatedInfo {
    pub location: LspLocation,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LspLocation {
    pub uri: String,
    pub range: LspRange,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LspIncrementalStats {
    pub incremental_tree_edits: usize,
    pub unit_cache_hits: usize,
    pub early_cutoff_saves: usize,
    pub last_cone_recomputed_callables: usize,
}

/// Startup configuration passed from `fouine lsp` CLI (`ADR-009`, `ADR-014`).
#[derive(Clone, Debug)]
pub struct LspStartOptions {
    pub cache_dir: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub pack: CompiledRulePack,
    pub exclude_paths: Vec<String>,
    pub ignores: Vec<IgnoreEntry>,
}

impl Default for LspStartOptions {
    fn default() -> Self {
        Self {
            cache_dir: None,
            workspace_root: None,
            pack: CompiledRulePack::embedded_default(),
            exclude_paths: Vec::new(),
            ignores: Vec::new(),
        }
    }
}

/// Demand-driven two-speed incremental LSP engine (`ADR-009`):
/// - **Tier A (`did_open_or_change`)**: incremental `Tree::edit` CST parse + single-file check
/// - **Tier B (`did_save`)**: re-extracts only dirty files, checks `CallableIr` & `CallableSummary`
///   early cutoff, and re-solves ONLY the reverse-caller SCC cone (leaving unrelated files untouched!)
/// - Uncommitted buffers NEVER leave the developer's machine and remote CAS is strictly read-only.
pub struct LspServerState {
    pub root_uri: String,
    pub disk_root: Option<PathBuf>,
    pub buffers: DetMap<RepoPath, String>,
    pub open_buffers: DetSet<RepoPath>,
    pub uri_overrides: DetMap<RepoPath, String>,
    pub trees: DetMap<RepoPath, Tree>,
    pub cached_units: DetMap<RepoPath, (ContentDigest, UnitFacts)>,
    skipped_inputs: DetSet<RepoPath>,
    fouineignore_excluded: Vec<String>,
    workspace_truncated: bool,
    ignore_notice_count: usize,
    pub cached_iac: Option<(ContentDigest, Vec<UnitFacts>)>,
    pub cached_secrets: DetMap<RepoPath, (ContentDigest, Vec<Finding>)>,
    pub cached_ir_digests: DetMap<CallableId, ContentDigest>,
    pub cached_summary_keys: DetMap<CallableId, ContentDigest>,
    pub cached_summaries: DetMap<CallableId, CallableSummary>,
    pub baseline_unit_cache: DetMap<(RepoPath, String), (ContentDigest, UnitFacts)>,
    pub baseline_secret_cache: DetMap<(RepoPath, String), (ContentDigest, Vec<Finding>)>,
    pub last_diagnostics: DetMap<RepoPath, Vec<LspDiagnostic>>,
    pub last_findings: Vec<Finding>,
    pub pack: CompiledRulePack,
    pub config: ScanConfig,
    pub stats: LspIncrementalStats,
    pub client_supports_snippets: bool,
    pub last_scan_ms: Option<u64>,
    pub state_label: String,
    pub status_message: Option<String>,
}

impl LspServerState {
    pub fn new(root_uri: impl Into<String>, cache_dir: Option<PathBuf>) -> Self {
        let base = ResourceBudget::detect().unwrap_or(ResourceBudget {
            jobs: 2,
            max_memory_bytes: Some(512 * 1024 * 1024),
        });
        let root_uri = root_uri.into();
        let disk_root = uri_to_fs_path(&root_uri);
        Self {
            root_uri,
            disk_root,
            buffers: DetMap::new(),
            open_buffers: DetSet::new(),
            uri_overrides: DetMap::new(),
            trees: DetMap::new(),
            cached_units: DetMap::new(),
            skipped_inputs: DetSet::new(),
            fouineignore_excluded: Vec::new(),
            workspace_truncated: false,
            ignore_notice_count: 0,
            cached_iac: None,
            cached_secrets: DetMap::new(),
            cached_ir_digests: DetMap::new(),
            cached_summary_keys: DetMap::new(),
            cached_summaries: DetMap::new(),
            baseline_unit_cache: DetMap::new(),
            baseline_secret_cache: DetMap::new(),
            last_diagnostics: DetMap::new(),
            last_findings: Vec::new(),
            pack: CompiledRulePack::builtin_default(),
            config: ScanConfig {
                budget: base.apply_profile(ResourceProfile::IdeBackground),
                cache_dir,
                ..Default::default()
            },
            stats: LspIncrementalStats::default(),
            client_supports_snippets: false,
            last_scan_ms: None,
            state_label: "ready".into(),
            status_message: None,
        }
    }

    /// Tier-A fast keystroke path (`textDocument/didChange` / `didOpen`): incrementally edits `Tree`
    /// via `Tree::edit`, updates ONLY this file's `UnitFacts` (including CST + dynamic taint rules),
    /// or runs fast IaC evaluation for IaC files, returning UTF-16 diagnostics without blocking on
    /// unrelated code files.
    pub fn did_open_or_change(&mut self, path: RepoPath, text: String) -> Vec<LspDiagnostic> {
        self.skipped_inputs.remove(&path);
        let text = String::from_utf8(normalize_newlines(text.as_bytes())).unwrap_or(text);
        let old_text = self.buffers.get(&path).map(String::as_str).unwrap_or("");
        let edit =
            (!old_text.is_empty() && old_text != text).then(|| compute_input_edit(old_text, &text));
        if let Some(ts_lang) = ts_language_for_buf(&path, Some(&text)) {
            let mut parser = Parser::new();
            if parser.set_language(&ts_lang).is_ok() {
                let new_tree = if let Some(mut old_tree) = self.trees.remove(&path)
                    && *old_tree.language() == ts_lang
                {
                    if let Some(ref ed) = edit {
                        old_tree.edit(ed);
                        self.stats.incremental_tree_edits += 1;
                    }
                    parser.parse(&text, Some(&old_tree))
                } else {
                    parser.parse(&text, None)
                };
                if let Some(t) = new_tree {
                    self.trees.insert(path.clone(), t);
                }
            }
        } else {
            self.trees.remove(&path);
        }

        self.buffers.insert(path.clone(), text.clone());
        let line_count = text.split('\n').count().max(1) as u32;
        let text_for_secrets = text.clone();
        let mut unit_suppressions: Vec<SuppressionRecord> = Vec::new();

        let mut findings = if frontend_for_buf(&path, Some(&text)).is_some() {
            let mut unit = self.refresh_single_unit(&path, &text);
            unit_suppressions = unit.suppressions.clone();
            self.pack.evaluate_standalone_shell_units(
                std::slice::from_mut(&mut unit),
                self.config.limits,
            );
            let units = vec![unit];
            let mut single_src = DetMap::new();
            single_src.insert(path.clone(), text);
            let graph = SymbolGraph::build(&units, self.config.limits.max_dispatch_targets);
            let solved = solve_taint_summaries(
                &graph,
                self.pack.taint_model_pack_digest,
                self.config.limits,
                &NoopSummaryCache,
                None,
            );
            let ast_meta = self.pack.ast_rule_meta_for_ids(
                units
                    .iter()
                    .flat_map(|u| u.ast_findings.iter().map(|f| f.rule_id.as_str())),
            );
            stitch_findings(
                &units,
                &single_src,
                &graph,
                &solved,
                &self.pack.taint_specs,
                &ast_meta,
            )
        } else if is_iac_path(&path)
            || (has_kustomization(&self.buffers) && fouine_iac::is_kustomize_input_path(&path))
        {
            let include_kustomize_json = has_kustomization(&self.buffers);
            let mut iac_files = DetMap::new();
            for (p, src) in &self.buffers {
                if is_iac_path(p)
                    || (include_kustomize_json && fouine_iac::is_kustomize_input_path(p))
                {
                    iac_files.insert(p.clone(), src.clone());
                }
            }
            let known = self.pack.known_rule_ids_ref();
            let (mut iac_units, embedded_snippets) =
                fouine_iac::analyze_iac_workspace_with_snippets(
                    &iac_files,
                    self.config.limits,
                    Some(known),
                );
            let skipped_refs: Vec<&RepoPath> = self.skipped_inputs.iter().collect();
            let excluded = self.effective_excluded_paths();
            fouine_iac::k8s::invalidate_policy_absence_for_inputs(
                &mut iac_units,
                self.global_incomplete_inputs(),
                &skipped_refs,
                &excluded,
            );
            fouine_iac::terraform::invalidate_terraform_absence_for_inputs(
                &mut iac_units,
                self.global_incomplete_inputs(),
                &skipped_refs,
                &excluded,
            );
            self.pack
                .evaluate_iac_graph_rules_with_limits(&mut iac_units, self.config.limits);
            self.pack.evaluate_embedded_snippets(
                &mut iac_units,
                &embedded_snippets,
                self.config.limits,
                self.config.debug_disable_prefilter,
                ts_language_for_id,
                |lang, spath, vsrc| {
                    let fe = frontend_for_lang(lang)?;
                    let models = self.pack.taint_models.models_for_unit(lang, spath);
                    let mut u = fe.extract_unit_facts(&ExtractionInput {
                        path: spath,
                        normalized_source: vsrc,
                        limits: self.config.limits,
                        known_rule_ids: Some(known),
                        taint_models: models.as_deref(),
                    });
                    u.redact_literals();
                    Some(u)
                },
            );
            for u in &iac_units {
                if u.path == path {
                    unit_suppressions.extend(u.suppressions.iter().cloned());
                }
            }
            let graph = SymbolGraph::build(&iac_units, self.config.limits.max_dispatch_targets);
            let solved = TaintSolveOutput::default();
            let ast_meta = self.pack.ast_rule_meta_for_ids(
                iac_units
                    .iter()
                    .flat_map(|u| u.ast_findings.iter().map(|f| f.rule_id.as_str())),
            );
            stitch_findings(
                &iac_units,
                &iac_files,
                &graph,
                &solved,
                &self.pack.taint_specs,
                &ast_meta,
            )
            .into_iter()
            .filter(|f| f.path == path)
            .collect()
        } else {
            Vec::new()
        };

        findings.extend(self.scan_secrets_cached(&path, &text_for_secrets));

        // Carry forward workspace cross-file taint findings for `path` without rebuilding
        // the entire workspace SymbolGraph on every keystroke, shifting lines across edits
        // and re-checking inline suppressions immediately.
        let carried_cross_file: Vec<Finding> = self
            .last_findings
            .iter()
            .filter(|f| f.path == path && f.code_flow.iter().any(|h| h.path != path))
            .filter_map(|f| {
                let mut carried = f.clone();
                if let Some(ref ed) = edit {
                    let (new_start, new_end) = shift_region_for_edit(
                        ed,
                        carried.region.start_line,
                        carried.region.start_column,
                        carried.region.end_line,
                        carried.region.end_column,
                    )?;
                    carried.region.start_line = new_start;
                    carried.region.end_line = new_end;
                    for hop in &mut carried.code_flow {
                        if hop.path == path {
                            let (hs, he) = shift_region_for_edit(
                                ed,
                                hop.region.start_line,
                                hop.region.start_column,
                                hop.region.end_line,
                                hop.region.end_column,
                            )?;
                            hop.region.start_line = hs;
                            hop.region.end_line = he;
                        }
                    }
                }
                if carried.region.start_line > line_count {
                    return None;
                }
                carried.suppression = match_suppression(
                    &unit_suppressions,
                    carried.rule_id.as_str(),
                    carried.region.start_line,
                )
                .or_else(|| {
                    match_suppression(
                        &unit_suppressions,
                        carried.rule_name.as_str(),
                        carried.region.start_line,
                    )
                });
                Some(carried)
            })
            .collect();
        findings.extend(carried_cross_file);

        dedup_findings(&mut findings);
        apply_repo_ignores(&mut findings, &self.config.ignores, None);

        // Update cached findings for this path while keeping workspace-wide findings for other files.
        self.last_findings.retain(|f| f.path != path);
        self.last_findings.extend(findings.iter().cloned());

        let diags: Vec<LspDiagnostic> = findings
            .iter()
            .filter(|f| f.suppression.is_none())
            .map(|f| self.finding_to_diagnostic(f))
            .collect();
        if diags.is_empty() {
            self.last_diagnostics.remove(&path);
        } else {
            self.last_diagnostics.insert(path, diags.clone());
        }
        diags
    }

    /// Tier-B graph path (`textDocument/didSave` and workspace sync):
    /// 1. Re-extracts ONLY files whose buffer content changed (100% cache hit on untouched files).
    /// 2. Identifies callables whose `CallableIr` digest changed or whose call target set changed.
    /// 3. Re-solves ONLY the affected SCCs + reverse-caller cone with automatic early cutoff when
    ///    a recomputed summary's digest equals the previous revision!
    pub fn did_save(&mut self, _saved_path: &RepoPath) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        let started = wall_clock_now();
        let diags = self.evaluate_workspace_graph(false);
        self.last_scan_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        diags
    }

    fn evaluate_workspace_graph(
        &mut self,
        hydrate_cas: bool,
    ) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        let active_paths: DetSet<RepoPath> = self.buffers.keys().cloned().collect();
        self.cached_units.retain(|p, _| active_paths.contains(p));
        self.cached_secrets.retain(|p, _| active_paths.contains(p));

        let buf_snapshot: Vec<(RepoPath, String)> = self
            .buffers
            .iter()
            .map(|(p, s)| (p.clone(), s.clone()))
            .collect();
        let cas = if hydrate_cas {
            self.config.cache_dir.as_ref().map(LocalCas::new)
        } else {
            None
        };
        let mut code_units: Vec<UnitFacts> = Vec::new();
        let mut unit_misses: Vec<(&RepoPath, &str, ContentDigest, Option<ContentDigest>)> =
            Vec::new();
        for (p, src) in &buf_snapshot {
            if frontend_for_buf(p, Some(src)).is_none() {
                continue;
            }
            let buf_digest = unit_buf_digest(src, &self.pack);
            if let Some((cached_digest, facts)) = self.cached_units.get(p)
                && *cached_digest == buf_digest
            {
                self.stats.unit_cache_hits += 1;
                code_units.push(facts.clone());
                continue;
            }
            let cas_key = cas.as_ref().map(|_| unit_cas_key(p, src, &self.pack));
            if let (Some(c), Some(k)) = (&cas, cas_key)
                && let Some(facts) = c.get_unit_facts(k)
            {
                self.stats.unit_cache_hits += 1;
                self.cached_units
                    .insert(p.clone(), (buf_digest, facts.clone()));
                code_units.push(facts);
                continue;
            }
            unit_misses.push((p, src.as_str(), buf_digest, cas_key));
        }
        if !unit_misses.is_empty() {
            let extracted: Vec<(&RepoPath, ContentDigest, Option<ContentDigest>, UnitFacts)> =
                unit_misses
                    .par_iter()
                    .map(|&(p, src, buf_digest, cas_key)| {
                        let facts = extract_unit_with_cst(
                            &self.pack,
                            &self.config,
                            p,
                            src,
                            buf_digest,
                            None,
                        );
                        (p, buf_digest, cas_key, facts)
                    })
                    .collect();
            for (p, buf_digest, cas_key, facts) in extracted {
                self.cached_units
                    .insert(p.clone(), (buf_digest, facts.clone()));
                if let (Some(c), Some(k)) = (&cas, cas_key) {
                    let _ = c.put_unit_facts(k, &facts);
                }
                code_units.push(facts);
            }
            if let Some(c) = &cas {
                let _ = c.flush_unit_pack();
            }
        }

        let known = self.pack.known_rule_ids_ref();
        // Evaluate standalone Shell graph rules before appending IaC units so `ShellIssue` nodes
        // on Dockerfile/CI units are never evaluated twice.
        self.pack
            .evaluate_standalone_shell_units(&mut code_units, self.config.limits);
        let mut units = code_units;
        let excluded = self.effective_excluded_paths();
        let iac_digest = {
            let limits_bytes = serde_json::to_vec(&self.config.limits).unwrap_or_default();
            let global_inc = [u8::from(self.global_incomplete_inputs())];
            let mut parts: Vec<&[u8]> = vec![
                self.pack.rpack_digest.as_bytes(),
                &global_inc,
                &limits_bytes,
            ];
            for ex in &excluded {
                parts.push(ex.as_bytes());
                parts.push(&[0]);
            }
            parts.push(&[0xff]);
            for sp in &self.skipped_inputs {
                parts.push(sp.as_str().as_bytes());
                parts.push(&[0]);
            }
            let include_kustomize_json = has_kustomization(&self.buffers);
            let mut iac_inputs = DetMap::new();
            for (p, src) in &self.buffers {
                if fouine_iac::is_iac_workspace_entry(p, src, include_kustomize_json) {
                    iac_inputs.insert(p.clone(), src.clone());
                }
            }
            let inv_digest =
                fouine_iac::IacInvocationKey::from_workspace_files("lsp", &iac_inputs, Vec::new())
                    .digest();
            parts.push(inv_digest.as_bytes());
            ContentDigest::hash("fouine.lsp-iac.v10", &parts)
        };
        let mut iac_units = if !self.buffers.iter().any(|(p, s)| {
            fouine_iac::is_iac_workspace_entry(p, s, has_kustomization(&self.buffers))
        }) {
            self.cached_iac = None;
            Vec::new()
        } else if let Some((cached_digest, cached)) = &self.cached_iac
            && *cached_digest == iac_digest
        {
            cached.clone()
        } else {
            let include_kustomize_json = has_kustomization(&self.buffers);
            let mut iac_inputs = DetMap::new();
            for (p, src) in &self.buffers {
                if fouine_iac::is_iac_workspace_entry(p, src, include_kustomize_json) {
                    iac_inputs.insert(p.clone(), src.clone());
                }
            }
            let (mut computed, embedded_snippets) = fouine_iac::analyze_iac_workspace_with_snippets(
                &iac_inputs,
                self.config.limits,
                Some(known),
            );
            let skipped_refs: Vec<&RepoPath> = self.skipped_inputs.iter().collect();
            fouine_iac::k8s::invalidate_policy_absence_for_inputs(
                &mut computed,
                self.global_incomplete_inputs(),
                &skipped_refs,
                &excluded,
            );
            fouine_iac::terraform::invalidate_terraform_absence_for_inputs(
                &mut computed,
                self.global_incomplete_inputs(),
                &skipped_refs,
                &excluded,
            );
            self.pack
                .evaluate_iac_graph_rules_with_limits(&mut computed, self.config.limits);
            self.pack.evaluate_embedded_snippets(
                &mut computed,
                &embedded_snippets,
                self.config.limits,
                self.config.debug_disable_prefilter,
                ts_language_for_id,
                |lang, spath, vsrc| {
                    let fe = frontend_for_lang(lang)?;
                    let models = self.pack.taint_models.models_for_unit(lang, spath);
                    let mut u = fe.extract_unit_facts(&ExtractionInput {
                        path: spath,
                        normalized_source: vsrc,
                        limits: self.config.limits,
                        known_rule_ids: Some(known),
                        taint_models: models.as_deref(),
                    });
                    u.redact_literals();
                    Some(u)
                },
            );
            self.cached_iac = Some((iac_digest, computed.clone()));
            computed
        };
        units.append(&mut iac_units);
        units.sort_by(|a, b| a.path.cmp(&b.path));

        let graph = SymbolGraph::build(&units, self.config.limits.max_dispatch_targets);
        let live_cids: DetSet<CallableId> = graph.callables.keys().copied().collect();

        let solved = if hydrate_cas
            && self.cached_summaries.is_empty()
            && let Some(c) = &cas
        {
            let out = solve_taint_summaries_with_jobs(
                &graph,
                self.pack.taint_model_pack_digest,
                self.config.limits,
                c,
                None,
                self.config.budget.jobs,
            );
            let _ = c.flush_summary_pack();
            for (&cid, (_, ir)) in &graph.callables {
                self.cached_ir_digests.insert(cid, ir.semantic_digest());
            }
            for (&cid, summary) in &out.summaries {
                self.cached_summaries.insert(cid, summary.clone());
            }
            let empty_prev = DetMap::new();
            for scc in &condense_scc_dag(&graph) {
                let scc_key = compute_scc_summary_key(
                    self.pack.taint_model_pack_digest,
                    scc,
                    &graph,
                    &self.cached_summaries,
                    &empty_prev,
                );
                for &cid in &scc.members {
                    self.cached_summary_keys.insert(cid, scc_key);
                }
            }
            out
        } else {
            let sccs = condense_scc_dag(&graph);

            let mut removed_cids: Vec<CallableId> = Vec::new();
            for &old_cid in self.cached_ir_digests.keys() {
                if !live_cids.contains(&old_cid) {
                    removed_cids.push(old_cid);
                }
            }
            for old_cid in removed_cids {
                self.cached_ir_digests.remove(&old_cid);
                self.cached_summary_keys.remove(&old_cid);
                self.cached_summaries.remove(&old_cid);
            }
            for (&cid, (_, ir)) in &graph.callables {
                self.cached_ir_digests.insert(cid, ir.semantic_digest());
            }

            let mut recomputed_callables = 0usize;
            let mut any_early_cutoff = false;
            let mut skipped_files = Vec::new();
            let empty_prev = DetMap::new();

            // `sccs` is topologically ordered bottom-up: each SCC's summary key hashes its own
            // `CallableIr`, Stage-2 resolved cross-file types, `call_edges`, and external callee
            // summary digests (`ADR-015 §3.1`), guaranteeing sound invalidation + early cutoff!
            for scc in &sccs {
                let scc_key = compute_scc_summary_key(
                    self.pack.taint_model_pack_digest,
                    scc,
                    &graph,
                    &self.cached_summaries,
                    &empty_prev,
                );
                let all_fresh = scc.members.iter().all(|cid| {
                    self.cached_summary_keys.get(cid) == Some(&scc_key)
                        && self.cached_summaries.contains_key(cid)
                });
                if all_fresh {
                    continue;
                }
                recomputed_callables += scc.members.len();
                let solved_map = solve_scc(
                    scc,
                    &graph,
                    &self.cached_summaries,
                    self.config.limits,
                    &mut skipped_files,
                );
                for (cid, new_summary) in solved_map {
                    let old_digest = self
                        .cached_summaries
                        .get(&cid)
                        .map(CallableSummary::semantic_digest);
                    let new_digest = new_summary.semantic_digest();
                    if old_digest == Some(new_digest) {
                        any_early_cutoff = true;
                    }
                    self.cached_summary_keys.insert(cid, scc_key);
                    self.cached_summaries.insert(cid, new_summary);
                }
            }

            if any_early_cutoff || (recomputed_callables == 0 && !graph.callables.is_empty()) {
                self.stats.early_cutoff_saves += 1;
            }
            self.stats.last_cone_recomputed_callables = recomputed_callables;

            TaintSolveOutput {
                summaries: self
                    .cached_summaries
                    .iter()
                    .filter(|(cid, _)| live_cids.contains(cid))
                    .map(|(cid, s)| (*cid, s.clone()))
                    .collect(),
                summary_keys: DetMap::new(),
                stats: Default::default(),
                skipped_files,
            }
        };

        let ast_meta = self.pack.ast_rule_meta_for_ids(
            units
                .iter()
                .flat_map(|u| u.ast_findings.iter().map(|f| f.rule_id.as_str())),
        );
        let mut findings = stitch_findings(
            &units,
            &self.buffers,
            &graph,
            &solved,
            &self.pack.taint_specs,
            &ast_meta,
        );
        let mut secret_misses: Vec<(&RepoPath, &str, ContentDigest)> = Vec::new();
        for (p, src) in &buf_snapshot {
            let digest = ContentDigest::hash(
                "fouine.lsp-secrets.v1",
                &[src.as_bytes(), self.pack.rpack_digest.as_bytes()],
            );
            if let Some((cached_digest, found)) = self.cached_secrets.get(p)
                && *cached_digest == digest
            {
                findings.extend(found.iter().cloned());
            } else {
                secret_misses.push((p, src.as_str(), digest));
            }
        }
        if !secret_misses.is_empty() {
            let scanned: Vec<(&RepoPath, ContentDigest, Vec<Finding>)> = secret_misses
                .par_iter()
                .map(|&(p, src, digest)| {
                    (
                        p,
                        digest,
                        self.pack.scan_secrets_as_findings(p.as_str(), src),
                    )
                })
                .collect();
            for (p, digest, found) in scanned {
                findings.extend(found.iter().cloned());
                self.cached_secrets.insert(p.clone(), (digest, found));
            }
        }
        dedup_findings(&mut findings);
        let known_ids = self.pack.known_rule_ids_ref();
        let _ = fouine_rules::apply_repo_ignores_audited(
            &mut findings,
            &self.config.ignores,
            self.config.reference_date.as_deref(),
            Some(known_ids),
        );
        self.last_findings = findings.clone();

        let prev_files: DetSet<RepoPath> = self
            .last_diagnostics
            .iter()
            .filter(|(_, d)| !d.is_empty())
            .map(|(p, _)| p.clone())
            .collect();
        let mut by_file: DetMap<RepoPath, Vec<LspDiagnostic>> = DetMap::new();
        for f in &findings {
            if f.suppression.is_some() {
                continue;
            }
            by_file
                .entry(f.path.clone())
                .or_default()
                .push(self.finding_to_diagnostic(f));
        }
        self.last_diagnostics = by_file.clone();
        for old_p in prev_files {
            by_file.entry(old_p).or_default();
        }
        by_file
    }

    fn effective_excluded_paths(&self) -> Vec<String> {
        let mut out = self.config.exclude_paths.clone();
        out.extend(self.fouineignore_excluded.iter().cloned());
        out.sort();
        out.dedup();
        out
    }

    fn global_incomplete_inputs(&self) -> bool {
        self.config.partial_scope || self.workspace_truncated || self.ignore_notice_count > 0
    }

    fn incomplete_inputs(&self) -> bool {
        !self.skipped_inputs.is_empty()
            || !self.config.exclude_paths.is_empty()
            || !self.fouineignore_excluded.is_empty()
            || self.global_incomplete_inputs()
            || self.cached_units.values().any(|(_, u)| u.skipped.is_some())
    }

    /// Indexes supported workspace files from `disk_root` without overwriting unsaved open buffers.
    pub fn index_workspace_from_disk(&mut self) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        let Some(root) = self.disk_root.clone() else {
            return DetMap::new();
        };
        let started = wall_clock_now();
        let loaded = match load_workspace_inputs_with_limits(
            &root,
            &[],
            &self.config.exclude_paths,
            self.config.limits,
        ) {
            Ok(inputs) => {
                self.skipped_inputs = inputs
                    .skipped
                    .into_iter()
                    .map(|(p, _)| p)
                    .filter(|p| !self.open_buffers.contains(p))
                    .collect();
                self.fouineignore_excluded = inputs.fouineignore_excluded;
                self.workspace_truncated = inputs.truncated;
                self.ignore_notice_count = inputs
                    .notifications
                    .iter()
                    .filter(|n| !matches!(n, fouine_worker::ScanNotification::Info { .. }))
                    .count();
                inputs.files
            }
            Err(err) => {
                self.state_label = "error".into();
                self.status_message = Some(format!("Failed to index workspace: {err}"));
                return DetMap::new();
            }
        };

        let loaded_keys: DetSet<RepoPath> = loaded.keys().cloned().collect();
        self.buffers
            .retain(|p, _| self.open_buffers.contains(p) || loaded_keys.contains(p));
        for (p, src) in loaded {
            if !self.open_buffers.contains(&p) {
                self.buffers.insert(p, src);
            }
        }

        let diags = self.evaluate_workspace_graph(true);
        self.last_scan_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        self.state_label = "ready".into();
        self.status_message = None;
        diags
    }

    fn is_eligible_path(&self, path: &RepoPath) -> bool {
        match &self.disk_root {
            Some(root) => is_workspace_file_eligible(root, path, &self.config.exclude_paths),
            None => {
                is_supported_file(path)
                    || self
                        .buffers
                        .get(path)
                        .is_some_and(|s| frontend_for_buf(path, Some(s)).is_some())
            }
        }
    }

    /// Handles `textDocument/didClose`: stops tracking the buffer as open and reverts to disk state
    /// (or clears diagnostics if the file was deleted/excluded). Avoids re-evaluating the workspace
    /// graph when the closed buffer already matches disk or had no tracked diagnostics.
    pub fn did_close(&mut self, path: &RepoPath) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        self.open_buffers.remove(path);

        let eligible = self.is_eligible_path(path);
        if let Some(root) = &self.disk_root {
            let abs = root.join(path.as_str());
            if eligible && abs.exists() {
                let Ok(text) = read_input(&abs, self.config.limits.max_file_bytes) else {
                    return self.index_workspace_from_disk();
                };
                self.skipped_inputs.remove(path);
                if self.buffers.get(path).map(String::as_str) == Some(text.as_str()) {
                    return DetMap::new();
                }
                self.trees.remove(path);
                self.buffers.insert(path.clone(), text);
                return self.did_save(path);
            }
        }

        self.trees.remove(path);
        let had_buffer = self.buffers.remove(path).is_some();
        let had_diags = self.last_diagnostics.contains_key(path);
        self.cached_units.remove(path);
        self.cached_secrets.remove(path);
        if !eligible && !had_diags {
            return DetMap::new();
        }
        if !had_buffer && !had_diags {
            return DetMap::new();
        }
        let mut res = self.did_save(path);
        res.entry(path.clone()).or_default();
        res
    }

    /// Handles `workspace/didChangeWatchedFiles` events for non-open files on disk.
    pub fn handle_watched_files(
        &mut self,
        changes: &[(String, u64)],
    ) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        let Some(root) = self.disk_root.clone() else {
            return DetMap::new();
        };
        let mut touched_any = false;
        let mut removed: Vec<RepoPath> = Vec::new();
        let mut anchor: Option<RepoPath> = None;

        for (uri, change_type) in changes {
            let Some(rp) = uri_to_repo_path(&self.root_uri, uri) else {
                continue;
            };
            if matches!(
                rp.file_name(),
                ".fouineignore" | ".gitignore" | ".fouine.yaml"
            ) {
                return self.index_workspace_from_disk();
            }
            if self.open_buffers.contains(&rp) {
                continue;
            }
            if *change_type == 3 {
                // Deleted
                let was_skipped = self.skipped_inputs.remove(&rp);
                if self.buffers.remove(&rp).is_some() || was_skipped {
                    self.cached_units.remove(&rp);
                    self.cached_secrets.remove(&rp);
                    self.trees.remove(&rp);
                    removed.push(rp.clone());
                    anchor.get_or_insert(rp);
                    touched_any = true;
                }
            } else if self.is_eligible_path(&rp) {
                let abs = root.join(rp.as_str());
                let Ok(text) = read_input(&abs, self.config.limits.max_file_bytes) else {
                    self.skipped_inputs.insert(rp.clone());
                    self.buffers.remove(&rp);
                    self.cached_units.remove(&rp);
                    self.cached_secrets.remove(&rp);
                    self.trees.remove(&rp);
                    removed.push(rp.clone());
                    anchor.get_or_insert(rp);
                    touched_any = true;
                    continue;
                };
                if self.skipped_inputs.remove(&rp)
                    || self.buffers.get(&rp).map(String::as_str) != Some(text.as_str())
                {
                    self.buffers.insert(rp.clone(), text);
                    anchor.get_or_insert(rp);
                    touched_any = true;
                }
            }
        }

        if !touched_any {
            return DetMap::new();
        }
        let anchor = anchor.unwrap_or_else(|| RepoPath::new("_").expect("valid path"));
        let mut out = self.did_save(&anchor);
        for rp in removed {
            out.entry(rp).or_default();
        }
        out
    }

    fn scan_secrets_cached(&mut self, path: &RepoPath, src: &str) -> Vec<Finding> {
        let digest = ContentDigest::hash(
            "fouine.lsp-secrets.v1",
            &[src.as_bytes(), self.pack.rpack_digest.as_bytes()],
        );
        if let Some((cached_digest, findings)) = self.cached_secrets.get(path)
            && *cached_digest == digest
        {
            return findings.clone();
        }
        let found = self.pack.scan_secrets_as_findings(path.as_str(), src);
        self.cached_secrets
            .insert(path.clone(), (digest, found.clone()));
        found
    }

    fn refresh_single_unit(&mut self, path: &RepoPath, text: &str) -> UnitFacts {
        let digest = unit_buf_digest(text, &self.pack);
        if let Some((cached_digest, facts)) = self.cached_units.get(path)
            && *cached_digest == digest
        {
            self.stats.unit_cache_hits += 1;
            return facts.clone();
        }
        let existing_tree = self.trees.get(path);
        let facts =
            extract_unit_with_cst(&self.pack, &self.config, path, text, digest, existing_tree);
        if frontend_for_buf(path, Some(text)).is_some() {
            self.cached_units
                .insert(path.clone(), (digest, facts.clone()));
        }
        facts
    }

    fn uri_for(&self, path: &RepoPath) -> String {
        if let Some(uri) = self.uri_overrides.get(path) {
            return uri.clone();
        }
        format!("{}/{}", self.root_uri.trim_end_matches('/'), path.as_str())
    }

    fn rule_category(&self, f: &Finding) -> &'static str {
        if self.pack.is_secret_rule(f.rule_id.as_str()) {
            return "secret";
        }
        if is_iac_path(&f.path) {
            return "iac";
        }
        if let Some(rule) = self.pack.rule_by_id(f.rule_id.as_str())
            && ((matches!(rule.mode, RuleMode::Graph(_))
                && !rule.languages.contains(&LanguageId::Shell))
                || rule.languages.iter().any(|l| {
                    matches!(
                        l,
                        LanguageId::Helm
                            | LanguageId::Kubernetes
                            | LanguageId::Terraform
                            | LanguageId::Dockerfile
                    )
                }))
        {
            return "iac";
        }
        "sast"
    }

    fn finding_to_diagnostic(&self, f: &Finding) -> LspDiagnostic {
        let mut diag = finding_to_lsp_diagnostic_with_buffers(
            &self.root_uri,
            &self.buffers,
            &self.uri_overrides,
            f,
        );
        diag.data = Some(LspDiagnosticData {
            rule_id: f.rule_id.as_str().to_string(),
            match_based_id: f.match_based_id.clone(),
            category: self.rule_category(f).to_string(),
            concern: f.concern,
            cwe: f.cwe_ids.first().copied(),
            suppressed: Some(f.suppression.is_some()),
        });
        diag
    }

    /// Generates an LSP 3.18 snippet quick-fix (or plain edit on 3.17 clients) for `#nosec <ID> -- reason`.
    pub fn suppression_code_action(
        &self,
        path: &RepoPath,
        rule_id: &str,
        line_0_based: u32,
    ) -> Value {
        self.build_suppression_action(path, rule_id, line_0_based, false)
    }

    /// Generates unified quick-fix code actions (`#nosec` primary + `fouine:disable` tool-scoped)
    /// across SAST, IaC, and Secrets (`ADR-016 §5–§6`).
    pub fn suppression_code_actions(
        &self,
        path: &RepoPath,
        rule_id: &str,
        line_0_based: u32,
    ) -> Vec<Value> {
        vec![
            self.build_suppression_action(path, rule_id, line_0_based, false),
            self.build_suppression_action(path, rule_id, line_0_based, true),
        ]
    }

    fn build_suppression_action(
        &self,
        path: &RepoPath,
        rule_id: &str,
        line_0_based: u32,
        tool_scoped: bool,
    ) -> Value {
        let is_xml_or_html = matches!(path.extension(), Some("xml" | "html" | "htm" | "xhtml"));
        let leader =
            suppression_comment_leader_for_buf(path, self.buffers.get(path).map(String::as_str));
        let (label, directive) = if tool_scoped {
            ("fouine:disable", "fouine:disable")
        } else if leader == "#" && !is_xml_or_html {
            ("#nosec", "nosec")
        } else {
            ("#nosec", "#nosec")
        };
        let indent = self
            .buffers
            .get(path)
            .and_then(|src| line_at_0based(src, line_0_based))
            .map(leading_whitespace)
            .unwrap_or("");
        let uri = self.uri_for(path);
        let pos = json!({ "line": line_0_based, "character": 0 });

        let snippet = if is_xml_or_html {
            format!("{indent}<!-- {directive} {rule_id} -- ${{1:reason}} -->\n")
        } else {
            format!("{indent}{leader} {directive} {rule_id} -- ${{1:reason}}\n")
        };
        let plain = if is_xml_or_html {
            format!("{indent}<!-- {directive} {rule_id} -- justification -->\n")
        } else {
            format!("{indent}{leader} {directive} {rule_id} -- justification\n")
        };

        if self.client_supports_snippets {
            json!({
                "title": format!("Suppress {rule_id} with justification ({label})"),
                "kind": "quickfix",
                "isPreferred": !tool_scoped,
                "edit": {
                    "documentChanges": [{
                        "textDocument": { "uri": uri, "version": null },
                        "edits": [{
                            "range": { "start": pos, "end": pos },
                            "snippet": { "kind": "snippet", "value": snippet }
                        }]
                    }]
                }
            })
        } else {
            json!({
                "title": format!("Suppress {rule_id} with justification ({label})"),
                "kind": "quickfix",
                "isPreferred": !tool_scoped,
                "edit": {
                    "changes": {
                        uri: [{
                            "range": { "start": pos, "end": pos },
                            "newText": plain
                        }]
                    }
                }
            })
        }
    }

    fn directive_refs(&self, path: &RepoPath) -> (Vec<suppression_lens::DirectiveRuleRef>, &str) {
        let Some(src) = self.buffers.get(path).map(String::as_str) else {
            return (Vec::new(), "");
        };
        if !contains_suppression_hint(src) {
            return (Vec::new(), src);
        }
        let outcome = extract_suppressions(
            src,
            Some(self.pack.known_rule_ids_ref()),
            SuppressionPolicy::RequireJustification,
        );
        let refs = suppression_lens::locate(src, &outcome.records);
        (refs, src)
    }

    fn suppressed_findings_for(
        &self,
        path: &RepoPath,
        rule_id: &str,
        target_line: u32,
    ) -> Vec<&Finding> {
        self.last_findings
            .iter()
            .filter(|f| {
                f.path == *path
                    && f.rule_id.as_str() == rule_id
                    && f.region.start_line == target_line
                    && f.suppression.as_ref().is_some_and(|s| !s.external)
            })
            .collect()
    }

    fn scan_complete(&self) -> bool {
        self.state_label == "ready" && !self.incomplete_inputs()
    }

    /// Returns LSP inlay hints showing rule concern, name, and match status after each
    /// Fouine rule ID in suppression directives within `[start_line_0, end_line_0]`.
    pub fn inlay_hints(&self, path: &RepoPath, start_line_0: u32, end_line_0: u32) -> Value {
        let (refs, src) = self.directive_refs(path);
        if refs.is_empty() {
            return Value::Array(Vec::new());
        }
        let complete = self.scan_complete();
        let mut hints = Vec::new();
        for dref in &refs {
            if dref.line_0 < start_line_0 || dref.line_0 > end_line_0 {
                continue;
            }
            if hints.len() >= suppression_lens::MAX_INLAY_HINTS {
                break;
            }
            let matched = self.suppressed_findings_for(path, &dref.rule_id, dref.target_line);
            let matched_count = matched.len();
            let finding_message = matched.first().map(|f| f.message.as_str());
            let Some(label) = suppression_lens::build_inlay_label(
                &self.pack,
                &dref.rule_id,
                matched_count,
                complete,
            ) else {
                continue;
            };
            let Some(line_text) = line_at_0based(src, dref.line_0) else {
                continue;
            };
            let col_1based = u32::try_from(dref.end_byte + 1).unwrap_or(u32::MAX);
            let character = byte_col_to_utf16(line_text, col_1based);
            let tooltip = suppression_lens::build_hover_markdown(
                &self.pack,
                dref,
                matched_count,
                finding_message,
                complete,
            )
            .unwrap_or_default();
            hints.push(json!({
                "position": { "line": dref.line_0, "character": character },
                "label": label,
                "paddingLeft": true,
                "tooltip": { "kind": "markdown", "value": tooltip }
            }));
        }
        Value::Array(hints)
    }

    /// Returns Markdown hover content for active findings, suppressed code, and
    /// suppression directives covering `(line_0based, utf16_col)`.
    pub fn hover_at(&self, path: &RepoPath, line_0based: u32, utf16_col: u32) -> Value {
        let byte_col_1based = self
            .buffers
            .get(path)
            .and_then(|src| line_at_0based(src, line_0based))
            .map(|line| utf16_to_byte_col_1based(line, utf16_col))
            .unwrap_or(utf16_col + 1);
        let byte_col_0 = usize::try_from(byte_col_1based.saturating_sub(1)).unwrap_or(0);
        let line_1based = line_0based + 1;

        let mut sections = Vec::new();

        // 1. Active findings (unchanged).
        let matching_active: Vec<&Finding> = self
            .last_findings
            .iter()
            .filter(|f| {
                f.path == *path
                    && f.suppression.is_none()
                    && span_covers(f.region, line_1based, byte_col_1based)
            })
            .collect();
        for f in &matching_active {
            let sev = suppression_lens::severity_label(f.severity);
            let header = if f.rule_name == f.rule_id.as_str() || f.rule_name.is_empty() {
                format!("`{}` — *{sev}*", f.rule_id)
            } else {
                format!("`{}` **(`{}`)** — *{sev}*", f.rule_id, f.rule_name)
            };
            let mut block = format!("{header}\n\n{}", f.message);
            if !f.cwe_ids.is_empty() {
                let cwes: Vec<String> = f
                    .cwe_ids
                    .iter()
                    .map(|c| format!("[CWE-{c}](https://cwe.mitre.org/data/definitions/{c}.html)"))
                    .collect();
                block.push_str(&format!("\n\n**Weaknesses:** {}", cwes.join(", ")));
            }
            if !f.code_flow.is_empty() {
                block.push_str("\n\n**Data / Provenance Flow:**\n");
                for (i, hop) in f.code_flow.iter().enumerate() {
                    block.push_str(&format!(
                        "{}. `{}:{}` — {}\n",
                        i + 1,
                        hop.path.as_str(),
                        hop.region.start_line,
                        hop.message
                    ));
                }
            }
            sections.push(block);
        }

        let (directive_refs, src) = self.directive_refs(path);

        // 2. Suppressed code (in-source suppressions covering this cursor position).
        let mut seen_suppressed: DetSet<(&str, u32)> = DetSet::new();
        let mut suppressed_range: Option<LspRange> = None;
        for f in &self.last_findings {
            if f.path != *path
                || !f.suppression.as_ref().is_some_and(|s| !s.external)
                || !span_covers(f.region, line_1based, byte_col_1based)
            {
                continue;
            }
            if !seen_suppressed.insert((f.rule_id.as_str(), f.region.start_line)) {
                continue;
            }
            if suppressed_range.is_none() {
                suppressed_range = Some(span_to_lsp_range(&self.buffers, path, f.region));
            }
            let dir_line = directive_refs
                .iter()
                .find(|r| r.rule_id == f.rule_id.as_str() && r.target_line == f.region.start_line)
                .map(|r| r.line_0 + 1);
            sections.push(suppression_lens::build_suppressed_finding_card(
                &self.pack, f, dir_line,
            ));
        }

        // 3. Directive line.
        let mut directive_only_range: Option<LspRange> = None;
        let line_refs: Vec<&suppression_lens::DirectiveRuleRef> = directive_refs
            .iter()
            .filter(|r| r.line_0 == line_0based)
            .collect();
        if !line_refs.is_empty()
            && let Some(line_text) = line_at_0based(src, line_0based)
        {
            let complete = self.scan_complete();
            let exact_ref = line_refs
                .iter()
                .copied()
                .find(|r| byte_col_0 >= r.start_byte && byte_col_0 < r.end_byte);
            if let Some(dref) = exact_ref {
                let matched = self.suppressed_findings_for(path, &dref.rule_id, dref.target_line);
                if let Some(md) = suppression_lens::build_hover_markdown(
                    &self.pack,
                    dref,
                    matched.len(),
                    matched.first().map(|f| f.message.as_str()),
                    complete,
                ) {
                    let s_char = byte_col_to_utf16(
                        line_text,
                        u32::try_from(dref.start_byte + 1).unwrap_or(u32::MAX),
                    );
                    let e_char = byte_col_to_utf16(
                        line_text,
                        u32::try_from(dref.end_byte + 1).unwrap_or(u32::MAX),
                    );
                    directive_only_range = Some(LspRange {
                        start: LspPosition {
                            line: line_0based,
                            character: s_char,
                        },
                        end: LspPosition {
                            line: line_0based,
                            character: e_char,
                        },
                    });
                    sections.push(md);
                }
            } else {
                let kw_start =
                    suppression_lens::directive_keyword_start(line_text, line_refs[0].start_byte);
                if byte_col_0 >= kw_start {
                    let mut pushed = false;
                    for dref in &line_refs {
                        let matched =
                            self.suppressed_findings_for(path, &dref.rule_id, dref.target_line);
                        if let Some(md) = suppression_lens::build_hover_markdown(
                            &self.pack,
                            dref,
                            matched.len(),
                            matched.first().map(|f| f.message.as_str()),
                            complete,
                        ) {
                            sections.push(md);
                            pushed = true;
                        }
                    }
                    if pushed {
                        let s_char = byte_col_to_utf16(
                            line_text,
                            u32::try_from(kw_start + 1).unwrap_or(u32::MAX),
                        );
                        let e_char = byte_col_to_utf16(
                            line_text,
                            u32::try_from(line_text.len() + 1).unwrap_or(u32::MAX),
                        );
                        directive_only_range = Some(LspRange {
                            start: LspPosition {
                                line: line_0based,
                                character: s_char,
                            },
                            end: LspPosition {
                                line: line_0based,
                                character: e_char,
                            },
                        });
                    }
                }
            }
        }

        if sections.is_empty() {
            return Value::Null;
        }

        let mut obj = serde_json::Map::new();
        obj.insert(
            "contents".to_string(),
            json!({
                "kind": "markdown",
                "value": sections.join("\n\n---\n\n")
            }),
        );
        let range = if let Some(r) = suppressed_range {
            Some(r)
        } else if matching_active.is_empty() {
            directive_only_range
        } else {
            None
        };
        if let Some(r) = range {
            obj.insert(
                "range".to_string(),
                serde_json::to_value(r).unwrap_or(Value::Null),
            );
        }
        Value::Object(obj)
    }

    pub fn local_status_json(&self) -> Value {
        let mut counts: DetMap<&str, usize> = DetMap::new();
        for f in &self.last_findings {
            if f.suppression.is_some() {
                continue;
            }
            let key = match f.severity {
                FindingSeverity::Error => "high",
                FindingSeverity::Warning => "medium",
                FindingSeverity::Note => "low",
            };
            *counts.entry(key).or_insert(0) += 1;
        }
        let root_str = self
            .disk_root
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| self.root_uri.clone());
        let mut out = json!({
            "root": root_str,
            "state": self.state_label,
            "engineVersion": fouine_core::ENGINE_VERSION,
            "ruleCount": self.pack.rules.len() + self.pack.secret_rules.len(),
            "indexedFiles": self.buffers.len(),
            "counts": counts,
        });
        let gaps = self.cached_iac.as_ref().map_or(0, |(_, units)| {
            units
                .iter()
                .map(|u| u.boundary_notices.len() + usize::from(u.skipped.is_some()))
                .sum::<usize>()
        }) + self.ignore_notice_count;
        out["incompleteCoverage"] =
            json!(self.incomplete_inputs() || gaps > 0 || self.state_label == "error");
        out["skippedInputs"] = json!(self.skipped_inputs.len());
        out["iacDiagnostics"] = json!(gaps);
        if !self.fouineignore_excluded.is_empty() {
            out["excludedPaths"] = json!(self.fouineignore_excluded);
        }
        if let Some(ms) = self.last_scan_ms {
            out["lastScanMs"] = json!(ms);
        }
        if let Some(msg) = &self.status_message {
            out["message"] = json!(msg);
        }
        out
    }

    pub fn panel_findings_json(&self, uri_filter: Option<&str>, query: Option<&str>) -> Value {
        let path_filter = uri_filter.and_then(|u| uri_to_repo_path(&self.root_uri, u));
        let parsed_query = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => match parse_local_query(q) {
                Ok(clauses) => Some(clauses),
                Err(err) => return json!({ "findings": [], "error": err }),
            },
            None => None,
        };

        let mut rows = Vec::new();
        let mut total_count = 0usize;
        let mut hidden_blocker_count = 0usize;
        let mut concern_counts: DetMap<String, usize> = DetMap::new();
        for f in &self.last_findings {
            if let Some(ref pf) = path_filter
                && &f.path != pf
            {
                continue;
            }
            total_count += 1;
            *concern_counts
                .entry(f.concern.as_str().to_string())
                .or_insert(0) += 1;
            let rule_tags = self.pack.rule_tags(f.rule_id.as_str());
            let category = self.rule_category(f);
            let sev_str = match f.severity {
                FindingSeverity::Error => "high",
                FindingSeverity::Warning => "medium",
                FindingSeverity::Note => "low",
            };
            if let Some(ref clauses) = parsed_query
                && !matches_local_query(clauses, f, category, sev_str, rule_tags)
            {
                if f.suppression.is_none() && f.severity == FindingSeverity::Error {
                    hidden_blocker_count += 1;
                }
                continue;
            }

            let cwes: Vec<Value> = f
                .cwe_ids
                .iter()
                .map(|c| json!({ "id": c, "name": format!("CWE-{c}") }))
                .collect();
            let flow: Vec<Value> = f
                .code_flow
                .iter()
                .map(|hop| {
                    let hop_uri = self.uri_for(&hop.path);
                    let hop_col = self
                        .buffers
                        .get(&hop.path)
                        .and_then(|s| line_at_0based(s, hop.region.start_line.saturating_sub(1)))
                        .map(|line| byte_col_to_utf16(line, hop.region.start_column))
                        .unwrap_or_else(|| hop.region.start_column.saturating_sub(1));
                    json!({
                        "uri": hop_uri,
                        "path": hop.path.as_str(),
                        "line": hop.region.start_line.saturating_sub(1),
                        "column": hop_col,
                        "message": hop.message,
                    })
                })
                .collect();
            let range = span_to_lsp_range(&self.buffers, &f.path, f.region);
            let status_str = if f.suppression.is_some() {
                "suppressed"
            } else {
                "detected"
            };
            rows.push(json!({
                "fingerprint": f.match_based_id,
                "matchBasedId": f.match_based_id,
                "title": f.message,
                "severity": sev_str,
                "status": status_str,
                "accepted": false,
                "type": category,
                "category": category,
                "concern": f.concern,
                "tags": rule_tags,
                "origin": "local",
                "provenance": "local",
                "rule": f.rule_id.as_str(),
                "ruleId": f.rule_id.as_str(),
                "scanner": "fouine",
                "path": f.path.as_str(),
                "uri": self.uri_for(&f.path),
                "range": range,
                "cwes": cwes,
                "codeFlow": flow,
                "webUrl": ""
            }));
        }
        json!({
            "findings": rows,
            "totalCount": total_count,
            "hiddenBlockerCount": hidden_blocker_count,
            "concernCounts": concern_counts,
        })
    }
}

#[allow(clippy::disallowed_methods)]
fn wall_clock_now() -> std::time::Instant {
    std::time::Instant::now()
}

fn uses_hash_comment(path: &RepoPath) -> bool {
    let fname = path.file_name();
    if fname == "Dockerfile"
        || fname.starts_with("Dockerfile.")
        || fname.ends_with(".Dockerfile")
        || fname == "Containerfile"
        || fname.starts_with("Containerfile.")
        || fname == "Makefile"
        || fname == "Gemfile"
        || fname == "Rakefile"
        || fname == ".env"
        || fname.starts_with(".env.")
    {
        return true;
    }
    matches!(
        path.extension(),
        Some(
            "yaml"
                | "yml"
                | "tpl"
                | "tf"
                | "tfvars"
                | "hcl"
                | "py"
                | "sh"
                | "bash"
                | "zsh"
                | "ksh"
                | "dash"
                | "ash"
                | "rb"
                | "toml"
                | "ini"
                | "cfg"
                | "conf"
                | "properties"
                | "dockerfile"
        )
    )
}

fn has_kustomization(buffers: &DetMap<RepoPath, String>) -> bool {
    buffers
        .keys()
        .any(|p| matches!(p.file_name(), "kustomization.yaml" | "kustomization.yml"))
}

fn is_iac_path(path: &RepoPath) -> bool {
    fouine_iac::is_iac_input_path(path)
}

fn line_at_0based(src: &str, line_0: u32) -> Option<&str> {
    src.lines().nth(line_0 as usize)
}

fn leading_whitespace(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && (bytes[end] == b' ' || bytes[end] == b'\t') {
        end += 1;
    }
    &line[..end]
}

fn byte_col_to_utf16(line_text: &str, byte_col_1based: u32) -> u32 {
    let mut target = usize::try_from(byte_col_1based.saturating_sub(1))
        .unwrap_or(0)
        .min(line_text.len());
    while target > 0 && !line_text.is_char_boundary(target) {
        target -= 1;
    }
    line_text[..target]
        .chars()
        .map(|ch| u32::try_from(ch.len_utf16()).unwrap_or(1))
        .sum()
}

fn utf16_to_byte_col_1based(line_text: &str, utf16_col: u32) -> u32 {
    let mut utf16_acc = 0u32;
    let mut byte_acc = 0usize;
    for ch in line_text.chars() {
        if utf16_acc >= utf16_col {
            break;
        }
        utf16_acc += u32::try_from(ch.len_utf16()).unwrap_or(1);
        byte_acc += ch.len_utf8();
    }
    u32::try_from(byte_acc + 1).unwrap_or(u32::MAX)
}

fn span_covers(r: fouine_core::SpanRegion, line_1: u32, byte_col_1: u32) -> bool {
    if line_1 < r.start_line || line_1 > r.end_line {
        return false;
    }
    if line_1 == r.start_line && byte_col_1 < r.start_column {
        return false;
    }
    if line_1 == r.end_line && r.end_column > r.start_column && byte_col_1 > r.end_column {
        return false;
    }
    true
}

fn span_to_lsp_range(
    buffers: &DetMap<RepoPath, String>,
    path: &RepoPath,
    region: fouine_core::SpanRegion,
) -> LspRange {
    let start_line_0 = region.start_line.saturating_sub(1);
    let end_line_0 = region.end_line.saturating_sub(1);
    let src = buffers.get(path).map(String::as_str);
    if region.start_line == region.end_line
        && region.start_column == 1
        && region.end_column == 1
        && let Some(line) = src.and_then(|s| line_at_0based(s, start_line_0))
    {
        let trimmed_end = line.trim_end();
        if !trimmed_end.trim().is_empty() {
            let lead_bytes = line.len() - line.trim_start().len();
            let start_char = byte_col_to_utf16(line, (lead_bytes + 1) as u32);
            let end_char = byte_col_to_utf16(line, (trimmed_end.len() + 1) as u32);
            return LspRange {
                start: LspPosition {
                    line: start_line_0,
                    character: start_char,
                },
                end: LspPosition {
                    line: end_line_0,
                    character: end_char,
                },
            };
        }
    }
    let start_char = src
        .and_then(|s| line_at_0based(s, start_line_0))
        .map(|l| byte_col_to_utf16(l, region.start_column))
        .unwrap_or_else(|| region.start_column.saturating_sub(1));
    let end_char = src
        .and_then(|s| line_at_0based(s, end_line_0))
        .map(|l| byte_col_to_utf16(l, region.end_column))
        .unwrap_or_else(|| region.end_column.saturating_sub(1));
    LspRange {
        start: LspPosition {
            line: start_line_0,
            character: start_char,
        },
        end: LspPosition {
            line: end_line_0,
            character: end_char,
        },
    }
}

fn ts_language_for_id(lang: LanguageId) -> Option<tree_sitter::Language> {
    match lang {
        LanguageId::Java => Some(fouine_lang_java::tree_sitter_language()),
        LanguageId::Go => Some(fouine_lang_go::tree_sitter_language()),
        LanguageId::Rust => Some(fouine_lang_rust::tree_sitter_language()),
        LanguageId::TypeScript => Some(fouine_lang_ts::tree_sitter_language(
            &RepoPath::new("embedded.ts").expect("valid"),
        )),
        LanguageId::Python => Some(fouine_lang_python::tree_sitter_language()),
        LanguageId::CSharp => Some(fouine_lang_csharp::tree_sitter_language()),
        LanguageId::Kotlin => Some(fouine_lang_kotlin::tree_sitter_language()),
        LanguageId::Php => Some(fouine_lang_php::tree_sitter_language()),
        LanguageId::C | LanguageId::Cpp => Some(fouine_lang_cpp::tree_sitter_language()),
        LanguageId::Ruby => Some(fouine_lang_ruby::tree_sitter_language()),
        LanguageId::Shell => Some(fouine_lang_shell::tree_sitter_language()),
        _ => None,
    }
}

fn ts_language_for_buf(path: &RepoPath, src_head: Option<&str>) -> Option<tree_sitter::Language> {
    if let Some(target) = fouine_ir::script::resolve_standalone_script(path, src_head)
        && let Some(lang) = target.language_id()
    {
        if lang == LanguageId::TypeScript {
            return Some(fouine_lang_ts::tree_sitter_language(path));
        }
        return ts_language_for_id(lang);
    }
    ts_language_for(path)
}

fn ts_language_for(path: &RepoPath) -> Option<tree_sitter::Language> {
    match path.extension()? {
        "java" => Some(fouine_lang_java::tree_sitter_language()),
        "go" => Some(fouine_lang_go::tree_sitter_language()),
        "rs" => Some(fouine_lang_rust::tree_sitter_language()),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            Some(fouine_lang_ts::tree_sitter_language(path))
        }
        "py" => Some(fouine_lang_python::tree_sitter_language()),
        "cs" => Some(fouine_lang_csharp::tree_sitter_language()),
        "kt" | "kts" => Some(fouine_lang_kotlin::tree_sitter_language()),
        "php" | "phtml" => Some(fouine_lang_php::tree_sitter_language()),
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh" | "hxx" => {
            Some(fouine_lang_cpp::tree_sitter_language())
        }
        "rb" => Some(fouine_lang_ruby::tree_sitter_language()),
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "ash" => {
            Some(fouine_lang_shell::tree_sitter_language())
        }
        _ => None,
    }
}

fn frontend_for_lang(lang: LanguageId) -> Option<Box<dyn LanguageFrontend>> {
    match lang {
        LanguageId::Java => Some(Box::new(JavaFrontend)),
        LanguageId::Go => Some(Box::new(GoFrontend)),
        LanguageId::Rust => Some(Box::new(RustFrontend)),
        LanguageId::TypeScript => Some(Box::new(TypeScriptFrontend)),
        LanguageId::Python => Some(Box::new(PythonFrontend)),
        LanguageId::CSharp => Some(Box::new(CSharpFrontend)),
        LanguageId::Kotlin => Some(Box::new(KotlinFrontend)),
        LanguageId::Php => Some(Box::new(PhpFrontend)),
        LanguageId::C => Some(Box::new(CFrontend)),
        LanguageId::Cpp => Some(Box::new(CppFrontend)),
        LanguageId::Ruby => Some(Box::new(RubyFrontend)),
        LanguageId::Shell => Some(Box::new(ShellFrontend)),
        _ => None,
    }
}

fn frontend_for_buf(path: &RepoPath, src_head: Option<&str>) -> Option<Box<dyn LanguageFrontend>> {
    if let Some(target) = fouine_ir::script::resolve_standalone_script(path, src_head) {
        return target.language_id().and_then(frontend_for_lang);
    }
    frontend_for(path)
}

fn frontend_for(path: &RepoPath) -> Option<Box<dyn LanguageFrontend>> {
    match path.extension()? {
        "java" | "xml" => Some(Box::new(JavaFrontend)),
        "go" => Some(Box::new(GoFrontend)),
        "rs" => Some(Box::new(RustFrontend)),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Box::new(TypeScriptFrontend)),
        "py" => Some(Box::new(PythonFrontend)),
        "cs" => Some(Box::new(CSharpFrontend)),
        "kt" | "kts" => Some(Box::new(KotlinFrontend)),
        "php" | "phtml" => Some(Box::new(PhpFrontend)),
        "c" | "h" => Some(Box::new(CFrontend)),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Box::new(CppFrontend)),
        "rb" => Some(Box::new(RubyFrontend)),
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "ash" => Some(Box::new(ShellFrontend)),
        _ => None,
    }
}

pub fn finding_to_lsp_diagnostic(root_uri: &str, f: &Finding) -> LspDiagnostic {
    let empty_bufs = DetMap::new();
    let empty_uris = DetMap::new();
    finding_to_lsp_diagnostic_with_buffers(root_uri, &empty_bufs, &empty_uris, f)
}

fn finding_to_lsp_diagnostic_with_buffers(
    root_uri: &str,
    buffers: &DetMap<RepoPath, String>,
    uri_overrides: &DetMap<RepoPath, String>,
    f: &Finding,
) -> LspDiagnostic {
    let severity = match f.severity {
        FindingSeverity::Error => 1,
        FindingSeverity::Warning => 2,
        FindingSeverity::Note => 3,
    };
    let category_label = f.concern.label(true);
    let cwe_tag = f
        .cwe_ids
        .first()
        .map(|c| format!("[CWE-{c}] "))
        .unwrap_or_default();
    let related_information = f
        .code_flow
        .iter()
        .map(|step| {
            let uri = uri_overrides.get(&step.path).cloned().unwrap_or_else(|| {
                format!("{}/{}", root_uri.trim_end_matches('/'), step.path.as_str())
            });
            LspRelatedInfo {
                location: LspLocation {
                    uri,
                    range: span_to_lsp_range(buffers, &step.path, step.region),
                },
                message: step.message.clone(),
            }
        })
        .collect();

    LspDiagnostic {
        range: span_to_lsp_range(buffers, &f.path, f.region),
        severity,
        code: f.rule_id.as_str().to_string(),
        source: "fouine".into(),
        message: if f.rule_name == f.rule_id.as_str() || f.rule_name.is_empty() {
            format!("{category_label} · {cwe_tag}{}: {}", f.rule_id, f.message)
        } else {
            format!(
                "{category_label} · {cwe_tag}{} ({}): {}",
                f.rule_id, f.rule_name, f.message
            )
        },
        related_information,
        data: None,
    }
}

fn dedup_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.region.cmp(&b.region))
            .then_with(|| a.code_flow.len().cmp(&b.code_flow.len()))
            .then_with(|| a.match_based_id.cmp(&b.match_based_id))
    });
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.path == b.path && a.region == b.region);
}

fn suppression_comment_leader_for_buf(path: &RepoPath, buf: Option<&str>) -> &'static str {
    if let Some(src) = buf
        && let Some(target) = fouine_ir::script::resolve_standalone_script(path, Some(src))
        && matches!(
            target.language_id(),
            Some(LanguageId::Shell | LanguageId::Python | LanguageId::Ruby)
        )
    {
        return "#";
    }
    suppression_comment_leader(path)
}

fn suppression_comment_leader(path: &RepoPath) -> &'static str {
    if matches!(path.extension(), Some("sql" | "lua" | "hs")) {
        return "--";
    }
    if uses_hash_comment(path) {
        return "#";
    }
    "//"
}

#[derive(Clone, Debug)]
struct LocalQueryTerm {
    negated: bool,
    field: Option<String>,
    value: String,
}

fn parse_local_query(query: &str) -> Result<Vec<Vec<LocalQueryTerm>>, String> {
    let mut or_groups: Vec<Vec<LocalQueryTerm>> = vec![Vec::new()];
    let tokens = tokenize_query(query)?;
    for tok in tokens {
        if tok.eq_ignore_ascii_case("AND") {
            continue;
        }
        if tok.eq_ignore_ascii_case("OR") {
            if or_groups.last().is_some_and(Vec::is_empty) {
                return Err("unexpected OR in query".into());
            }
            or_groups.push(Vec::new());
            continue;
        }
        let (negated, body) = if let Some(rest) = tok.strip_prefix('-') {
            (true, rest)
        } else {
            (false, tok.as_str())
        };
        if body.is_empty() {
            return Err("empty negated term".into());
        }
        let (field, val) = if let Some((k, v)) = body.split_once(':') {
            let key = k.to_ascii_lowercase();
            match key.as_str() {
                "severity" | "concern" | "tag" | "type" | "category" | "file" | "path" | "rule"
                | "cwe" | "status" => {
                    if v.is_empty() {
                        return Err(format!("missing value after `{key}:`"));
                    }
                    (Some(key), v.to_ascii_lowercase())
                }
                _ => return Err(format!("unsupported filter field `{key}`")),
            }
        } else {
            (None, body.to_ascii_lowercase())
        };
        or_groups
            .last_mut()
            .expect("non-empty or_groups")
            .push(LocalQueryTerm {
                negated,
                field,
                value: val,
            });
    }
    if or_groups.last().is_some_and(Vec::is_empty) {
        return Err("trailing OR in query".into());
    }
    Ok(or_groups)
}

fn tokenize_query(query: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in query.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in filter query".into());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn matches_local_query(
    or_groups: &[Vec<LocalQueryTerm>],
    f: &Finding,
    category: &str,
    sev_str: &str,
    rule_tags: &[String],
) -> bool {
    or_groups.iter().any(|group| {
        group.iter().all(|term| {
            let matched = match term.field.as_deref() {
                Some("severity") => sev_str == term.value,
                Some("concern") => f.concern.as_str() == term.value,
                Some("tag") => rule_tags.iter().any(|t| t == &term.value),
                Some("type" | "category") => {
                    category == term.value || (term.value == "code" && category == "sast")
                }
                Some("file" | "path") => f.path.as_str().to_ascii_lowercase().contains(&term.value),
                Some("rule") => {
                    f.rule_id
                        .as_str()
                        .to_ascii_lowercase()
                        .contains(&term.value)
                        || f.rule_name.to_ascii_lowercase().contains(&term.value)
                }
                Some("cwe") => {
                    let needle = term.value.trim_start_matches("cwe-");
                    f.cwe_ids.iter().any(|c| c.to_string() == needle)
                }
                Some("status") => {
                    let st = if f.suppression.is_some() {
                        "suppressed"
                    } else {
                        "detected"
                    };
                    st == term.value
                }
                _ => {
                    f.message.to_ascii_lowercase().contains(&term.value)
                        || f.rule_id
                            .as_str()
                            .to_ascii_lowercase()
                            .contains(&term.value)
                        || f.rule_name.to_ascii_lowercase().contains(&term.value)
                        || f.path.as_str().to_ascii_lowercase().contains(&term.value)
                }
            };
            if term.negated { !matched } else { matched }
        })
    })
}

/// Standards-compliant LSP 3.17/3.18 JSON-RPC stdio server (`fouine lsp --stdio`).
pub fn run_stdio_server(cache_dir: Option<PathBuf>) -> io::Result<()> {
    run_stdio_server_with_pack(cache_dir, CompiledRulePack::embedded_default())
}

/// Starts the stdio LSP server with an explicit resolved `CompiledRulePack` (`--managed --rpack ...` or `.fouine.yaml`).
pub fn run_stdio_server_with_pack(
    cache_dir: Option<PathBuf>,
    pack: CompiledRulePack,
) -> io::Result<()> {
    run_stdio_server_with_options(LspStartOptions {
        cache_dir,
        pack,
        ..Default::default()
    })
}

/// Starts the stdio LSP server with full resolved options (`pack`, `exclude_paths`, `ignores`, `workspace_root`).
pub fn run_stdio_server_with_options(opts: LspStartOptions) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    run_stdio_loop(&mut reader, &mut writer, opts)
}

fn run_stdio_loop<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    opts: LspStartOptions,
) -> io::Result<()> {
    let mut state = LspServerState::new("file://", opts.cache_dir);
    state.pack = opts.pack;
    state.config.exclude_paths = opts.exclude_paths;
    state.config.ignores = opts.ignores;
    let fallback_workspace = opts.workspace_root;
    let mut shutdown_requested = false;

    while let Some(msg) = read_lsp_message(reader)? {
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();

        match method {
            "initialize" => {
                let params = msg.get("params");
                let root = params
                    .and_then(|p| p.get("workspaceFolders"))
                    .and_then(|wf| wf.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|f| f.get("uri"))
                    .and_then(|u| u.as_str())
                    .or_else(|| {
                        params
                            .and_then(|p| p.get("rootUri"))
                            .and_then(|u| u.as_str())
                    });

                if let Some(root_uri) = root {
                    state.root_uri = root_uri.to_string();
                    state.disk_root = uri_to_fs_path(root_uri);
                } else if let Some(ref ws) = fallback_workspace {
                    let abs = fs::canonicalize(ws).unwrap_or_else(|_| ws.clone());
                    state.root_uri = fs_path_to_uri(&abs);
                    state.disk_root = Some(abs);
                }

                state.client_supports_snippets = client_supports_snippet_edits(params);

                if let Some(req_id) = id {
                    write_lsp_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "capabilities": {
                                    "positionEncoding": "utf-16",
                                    "textDocumentSync": { "openClose": true, "change": 1, "save": true },
                                    "hoverProvider": true,
                                    "inlayHintProvider": true,
                                    "codeActionProvider": { "codeActionKinds": ["quickfix"] },
                                    "experimental": {
                                        "fouine": {
                                            "protocol": FOUINE_LSP_PROTOCOL,
                                            "requests": FOUINE_REQUESTS,
                                            "engineVersion": fouine_core::ENGINE_VERSION,
                                            "ruleCount": state.pack.rules.len()
                                        }
                                    }
                                },
                                "serverInfo": {
                                    "name": "fouine",
                                    "version": fouine_core::ENGINE_VERSION
                                }
                            }
                        }),
                    )?;
                }
            }
            "initialized" => {
                if state.disk_root.is_some() {
                    state.state_label = "starting".into();
                    publish_status(writer, &state.local_status_json())?;
                    let all = state.index_workspace_from_disk();
                    for (p, diags) in all {
                        let uri = state.uri_for(&p);
                        publish_diagnostics(writer, &uri, &diags)?;
                    }
                    publish_status(writer, &state.local_status_json())?;
                }
            }
            "textDocument/didOpen" => {
                if let Some(td) = msg.get("params").and_then(|p| p.get("textDocument"))
                    && let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(|u| u.as_str()),
                        td.get("text").and_then(|t| t.as_str()),
                    )
                    && let Some(rp) = uri_to_repo_path(&state.root_uri, uri)
                {
                    if !state.is_eligible_path(&rp) {
                        publish_diagnostics(writer, uri, &[])?;
                    } else {
                        let norm = String::from_utf8(normalize_newlines(text.as_bytes()))
                            .unwrap_or_else(|_| text.to_string());
                        state.open_buffers.insert(rp.clone());
                        state.uri_overrides.insert(rp.clone(), uri.to_string());
                        let unchanged_indexed = !state.cached_units.is_empty()
                            && state.buffers.get(&rp).map(String::as_str) == Some(norm.as_str());
                        let diags = if unchanged_indexed {
                            state.last_diagnostics.get(&rp).cloned().unwrap_or_default()
                        } else {
                            state.did_open_or_change(rp, norm)
                        };
                        publish_diagnostics(writer, uri, &diags)?;
                        if !unchanged_indexed {
                            publish_status(writer, &state.local_status_json())?;
                        }
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(params) = msg.get("params")
                    && let Some(uri) = params
                        .get("textDocument")
                        .and_then(|t| t.get("uri"))
                        .and_then(|u| u.as_str())
                    && let Some(text) = params
                        .get("contentChanges")
                        .and_then(|c| c.as_array())
                        .and_then(|a| a.last())
                        .and_then(|c| c.get("text"))
                        .and_then(|t| t.as_str())
                    && let Some(rp) = uri_to_repo_path(&state.root_uri, uri)
                {
                    if !state.is_eligible_path(&rp) {
                        publish_diagnostics(writer, uri, &[])?;
                    } else {
                        state.open_buffers.insert(rp.clone());
                        state.uri_overrides.insert(rp.clone(), uri.to_string());
                        let diags = state.did_open_or_change(rp, text.to_string());
                        publish_diagnostics(writer, uri, &diags)?;
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = msg
                    .get("params")
                    .and_then(|p| p.get("textDocument"))
                    .and_then(|t| t.get("uri"))
                    .and_then(|u| u.as_str())
                    && let Some(rp) = uri_to_repo_path(&state.root_uri, uri)
                {
                    let all = state.did_save(&rp);
                    for (p, diags) in all {
                        let file_uri = state.uri_for(&p);
                        publish_diagnostics(writer, &file_uri, &diags)?;
                    }
                    publish_status(writer, &state.local_status_json())?;
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = msg
                    .get("params")
                    .and_then(|p| p.get("textDocument"))
                    .and_then(|t| t.get("uri"))
                    .and_then(|u| u.as_str())
                    && let Some(rp) = uri_to_repo_path(&state.root_uri, uri)
                {
                    let all = state.did_close(&rp);
                    if !all.is_empty() {
                        for (p, diags) in all {
                            let file_uri = state.uri_for(&p);
                            publish_diagnostics(writer, &file_uri, &diags)?;
                        }
                        publish_status(writer, &state.local_status_json())?;
                    }
                }
            }
            "workspace/didChangeWatchedFiles" => {
                if let Some(arr) = msg
                    .get("params")
                    .and_then(|p| p.get("changes"))
                    .and_then(|c| c.as_array())
                {
                    let changes: Vec<(String, u64)> = arr
                        .iter()
                        .filter_map(|item| {
                            let uri = item.get("uri").and_then(|u| u.as_str())?;
                            let typ = item.get("type").and_then(|t| t.as_u64()).unwrap_or(2);
                            Some((uri.to_string(), typ))
                        })
                        .collect();
                    let all = state.handle_watched_files(&changes);
                    if !all.is_empty() {
                        for (p, diags) in all {
                            let file_uri = state.uri_for(&p);
                            publish_diagnostics(writer, &file_uri, &diags)?;
                        }
                        publish_status(writer, &state.local_status_json())?;
                    }
                }
            }
            "textDocument/hover" => {
                if let Some(req_id) = id {
                    let result = msg
                        .get("params")
                        .and_then(|params| {
                            let uri = params
                                .get("textDocument")
                                .and_then(|t| t.get("uri"))
                                .and_then(|u| u.as_str())?;
                            let pos = params.get("position")?;
                            let line = pos.get("line")?.as_u64()? as u32;
                            let character = pos.get("character")?.as_u64()? as u32;
                            let rp = uri_to_repo_path(&state.root_uri, uri)?;
                            Some(state.hover_at(&rp, line, character))
                        })
                        .unwrap_or(Value::Null);
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "textDocument/inlayHint" => {
                if let Some(req_id) = id {
                    let result = msg
                        .get("params")
                        .and_then(|params| {
                            let uri = params
                                .get("textDocument")
                                .and_then(|t| t.get("uri"))
                                .and_then(|u| u.as_str())?;
                            let range = params.get("range")?;
                            let start_line = range.get("start")?.get("line")?.as_u64()? as u32;
                            let end_line = range.get("end")?.get("line")?.as_u64()? as u32;
                            let rp = uri_to_repo_path(&state.root_uri, uri)?;
                            Some(state.inlay_hints(&rp, start_line, end_line))
                        })
                        .unwrap_or_else(|| Value::Array(Vec::new()));
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "textDocument/codeAction" => {
                if let Some(req_id) = id {
                    let mut actions = Vec::new();
                    if let Some(params) = msg.get("params")
                        && let Some(uri) = params
                            .get("textDocument")
                            .and_then(|t| t.get("uri"))
                            .and_then(|u| u.as_str())
                        && let Some(rp) = uri_to_repo_path(&state.root_uri, uri)
                        && let Some(diags) = params
                            .get("context")
                            .and_then(|c| c.get("diagnostics"))
                            .and_then(|d| d.as_array())
                    {
                        for d in diags {
                            let src = d.get("source").and_then(|s| s.as_str());
                            if let Some(src) = src
                                && src != "fouine"
                            {
                                continue;
                            }
                            if let Some(code) = d.get("code").and_then(|c| c.as_str()) {
                                if code == "H-META-001" {
                                    continue;
                                }
                                let line = d
                                    .get("range")
                                    .and_then(|r| r.get("start"))
                                    .and_then(|s| s.get("line"))
                                    .and_then(|l| l.as_u64())
                                    .unwrap_or(0) as u32;
                                actions.extend(state.suppression_code_actions(&rp, code, line));
                            }
                        }
                    }
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": actions }),
                    )?;
                }
            }
            "fouine/status" => {
                if let Some(req_id) = id {
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": state.local_status_json() }),
                    )?;
                }
            }
            "fouine/findings" => {
                if let Some(req_id) = id {
                    let params = msg.get("params");
                    let uri = params.and_then(|p| p.get("uri")).and_then(|u| u.as_str());
                    let query = params.and_then(|p| p.get("query")).and_then(|q| q.as_str());
                    write_lsp_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": state.panel_findings_json(uri, query)
                        }),
                    )?;
                }
            }
            "fouine/rescan" => {
                if let Some(req_id) = id {
                    let all = state.index_workspace_from_disk();
                    for (p, diags) in all {
                        let file_uri = state.uri_for(&p);
                        publish_diagnostics(writer, &file_uri, &diags)?;
                    }
                    let status = state.local_status_json();
                    publish_status(writer, &status)?;
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": status }),
                    )?;
                }
            }
            "fouine/changes" => {
                if let Some(req_id) = id {
                    let params: changes::ChangesParams = msg
                        .get("params")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    let result = state.changes_json(&params);
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "shutdown" => {
                shutdown_requested = true;
                if let Some(req_id) = id {
                    write_lsp_message(
                        writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": null }),
                    )?;
                }
            }
            "exit" => {
                let _ = shutdown_requested;
                break;
            }
            _ => {
                if let Some(req_id) = id
                    && !method.starts_with("$/")
                {
                    write_lsp_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": format!("Method not found: {method}")
                            }
                        }),
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn client_supports_snippet_edits(params: Option<&Value>) -> bool {
    let Some(ws_edit) = params
        .and_then(|p| p.get("capabilities"))
        .and_then(|c| c.get("workspace"))
        .and_then(|w| w.get("workspaceEdit"))
    else {
        return false;
    };
    let doc_changes = ws_edit
        .get("documentChanges")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let snippet_support = ws_edit
        .get("snippetEditSupport")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    doc_changes && snippet_support
}

/// Hard 16 MiB cap on incoming JSON-RPC messages and 8 KiB per header line to prevent OOM DoS.
const MAX_LSP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LSP_HEADER_LINES: usize = 32;
const MAX_LSP_HEADER_LINE_BYTES: usize = 8 * 1024;

fn point_at_byte(text: &str, byte_offset: usize) -> Point {
    let slice = &text[..byte_offset];
    let mut row = 0usize;
    let mut last_nl = 0usize;
    for (idx, b) in slice.bytes().enumerate() {
        if b == b'\n' {
            row += 1;
            last_nl = idx + 1;
        }
    }
    Point::new(row, byte_offset - last_nl)
}

/// Computes a minimal UTF-8-aligned `InputEdit` diff between `old_text` and `new_text`
/// with exact `(row, col)` `Point` coordinates so `tree-sitter` reuses unchanged prefix/suffix subtrees.
fn compute_input_edit(old_text: &str, new_text: &str) -> InputEdit {
    let old_bytes = old_text.as_bytes();
    let new_bytes = new_text.as_bytes();
    let min_len = old_bytes.len().min(new_bytes.len());

    let mut prefix = 0usize;
    while prefix < min_len && old_bytes[prefix] == new_bytes[prefix] {
        prefix += 1;
    }
    while prefix > 0 && (!old_text.is_char_boundary(prefix) || !new_text.is_char_boundary(prefix)) {
        prefix -= 1;
    }

    let mut suffix = 0usize;
    while prefix + suffix < min_len
        && old_bytes[old_bytes.len() - 1 - suffix] == new_bytes[new_bytes.len() - 1 - suffix]
    {
        suffix += 1;
    }
    while suffix > 0
        && (!old_text.is_char_boundary(old_bytes.len() - suffix)
            || !new_text.is_char_boundary(new_bytes.len() - suffix))
    {
        suffix -= 1;
    }

    let old_end = old_bytes.len() - suffix;
    let new_end = new_bytes.len() - suffix;

    InputEdit {
        start_byte: prefix,
        old_end_byte: old_end,
        new_end_byte: new_end,
        start_position: point_at_byte(old_text, prefix),
        old_end_position: point_at_byte(old_text, old_end),
        new_end_position: point_at_byte(new_text, new_end),
    }
}

fn shift_region_for_edit(
    ed: &InputEdit,
    start_line_1: u32,
    start_col_1: u32,
    end_line_1: u32,
    end_col_1: u32,
) -> Option<(u32, u32)> {
    let finding_start = (
        start_line_1.saturating_sub(1) as usize,
        start_col_1.saturating_sub(1) as usize,
    );
    let finding_end = (
        end_line_1.saturating_sub(1) as usize,
        end_col_1.saturating_sub(1) as usize,
    );
    let edit_start = (ed.start_position.row, ed.start_position.column);
    let edit_old_end = (ed.old_end_position.row, ed.old_end_position.column);
    let delta = (ed.new_end_position.row as i64) - (ed.old_end_position.row as i64);

    if edit_start >= finding_end {
        return Some((start_line_1, end_line_1.max(start_line_1)));
    }
    if edit_old_end <= finding_start {
        let new_start = (start_line_1 as i64) + delta;
        let new_end = (end_line_1 as i64) + delta;
        return (new_start >= 1).then(|| (new_start as u32, new_end.max(new_start) as u32));
    }
    // Edit overlaps the finding span itself (sink rewritten or deleted); drop the stale carried
    // diagnostic immediately until `didSave` re-solves the workspace graph.
    None
}

fn unit_buf_digest(text: &str, pack: &CompiledRulePack) -> ContentDigest {
    ContentDigest::hash(
        "fouine.lsp-buf.v17",
        &[
            text.as_bytes(),
            pack.rpack_digest.as_bytes(),
            pack.taint_model_pack_digest.as_bytes(),
        ],
    )
}

fn unit_cas_key(path: &RepoPath, text: &str, pack: &CompiledRulePack) -> ContentDigest {
    ContentDigest::hash(
        "fouine.lsp-cas-unit.v14",
        &[
            path.as_str().as_bytes(),
            text.as_bytes(),
            pack.rpack_digest.as_bytes(),
            pack.taint_model_pack_digest.as_bytes(),
        ],
    )
}

fn extract_unit_with_cst(
    pack: &CompiledRulePack,
    config: &ScanConfig,
    path: &RepoPath,
    text: &str,
    digest: ContentDigest,
    existing_tree: Option<&Tree>,
) -> UnitFacts {
    if let Some(frontend) = frontend_for_buf(path, Some(text)) {
        let known = pack.known_rule_ids_ref();
        let lang_models = pack
            .taint_models
            .models_for_unit(frontend.language_id(), path);
        let mut facts = frontend.extract_unit_facts(&ExtractionInput {
            path,
            normalized_source: text,
            limits: config.limits,
            known_rule_ids: Some(known),
            taint_models: lang_models.as_deref(),
        });
        facts.redact_literals();
        append_cst_and_dynamic_taint_findings(pack, config, path, text, &mut facts, existing_tree);
        return facts;
    }
    UnitFacts {
        file_id: fouine_core::FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Unknown,
        content_digest: digest,
        declarations: Vec::new(),
        imports: fouine_ir::ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: fouine_ir::SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    }
}

fn append_cst_and_dynamic_taint_findings(
    pack: &CompiledRulePack,
    config: &ScanConfig,
    path: &RepoPath,
    text: &str,
    facts: &mut UnitFacts,
    existing_tree: Option<&Tree>,
) {
    if facts.skipped.is_some() {
        return;
    }
    let has_cst_or_taint = pack.has_cst_or_dynamic_taint_rules();
    let has_regex = pack.has_top_level_regex_rules();
    if !has_cst_or_taint && !has_regex {
        return;
    }
    let Some(ts_lang) = ts_language_for_buf(path, Some(text)) else {
        return;
    };
    let rel_path = path.as_str();
    let mut all_matches = if has_regex {
        pack.match_top_level_regex_rules(facts.language, Some(rel_path), text)
    } else {
        Vec::new()
    };
    if has_cst_or_taint
        && pack.needs_cst_parse_for_path(
            facts.language,
            Some(rel_path),
            text,
            config.debug_disable_prefilter,
        )
    {
        let parsed_tree;
        let tree_ref = if let Some(existing) = existing_tree {
            existing
        } else {
            let mut parser = Parser::new();
            if parser.set_language(&ts_lang).is_err() {
                return;
            }
            let Some(t) = parser.parse(text, None) else {
                return;
            };
            parsed_tree = t;
            &parsed_tree
        };

        all_matches.extend(pack.match_all_cst_and_dynamic_taint_rules(
            tree_ref,
            facts.language,
            Some(rel_path),
            text,
            config.debug_disable_prefilter,
        ));
    }
    if all_matches.is_empty() {
        return;
    }

    for m in all_matches {
        let msg = pack
            .rule_message(m.rule_id.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Pattern match for {}", m.rule_id));
        facts.ast_findings.push(AstFindingCandidate {
            rule_id: m.rule_id.as_str().to_string(),
            message: msg,
            callable_qname: format!("<cst:{}>", facts.path),
            span: m.span,
            normalized_match: fouine_ir::hash_normalized_match(&m.normalized_match),
            origin: None,
            dependencies: Some(fouine_ir::FindingDependencies {
                scope: fouine_ir::FindingDependencyKind::File,
                scope_path: None,
                files: vec![facts.path.clone()],
            }),
        });
    }
    facts.ast_findings.sort();
    facts.ast_findings.dedup();
}

fn percent_decode_uri_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn uri_to_fs_path(uri: &str) -> Option<PathBuf> {
    let decoded = percent_decode_uri_path(uri)?;
    let rest = decoded.strip_prefix("file://")?;
    if rest.is_empty() || rest == "/" {
        return None;
    }
    // Handle Windows drive URI (`file:///C:/...` -> `C:/...`).
    let path_str = if rest.starts_with('/') && rest.as_bytes().get(2).is_some_and(|b| *b == b':') {
        &rest[1..]
    } else {
        rest
    };
    Some(PathBuf::from(path_str))
}

fn fs_path_to_uri(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

fn uri_to_repo_path(root_uri: &str, uri: &str) -> Option<RepoPath> {
    let decoded_root = percent_decode_uri_path(root_uri.trim_end_matches('/'))?;
    let decoded_uri = percent_decode_uri_path(uri)?;
    let stripped = decoded_uri
        .strip_prefix(&decoded_root)
        .unwrap_or(&decoded_uri)
        .trim_start_matches("file://")
        .trim_start_matches('/');
    RepoPath::new(stripped).ok()
}

fn publish_diagnostics(
    writer: &mut impl Write,
    uri: &str,
    diags: &[LspDiagnostic],
) -> io::Result<()> {
    write_lsp_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diags
            }
        }),
    )
}

fn publish_status(writer: &mut impl Write, status: &Value) -> io::Result<()> {
    write_lsp_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "fouine/statusChanged",
            "params": status
        }),
    )
}

fn read_lsp_message(reader: &mut impl BufRead) -> io::Result<Option<Value>> {
    let mut content_len: Option<usize> = None;
    let mut lines_read = 0usize;
    loop {
        if lines_read >= MAX_LSP_HEADER_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LSP header block exceeded maximum line count",
            ));
        }
        let mut header_bytes = Vec::new();
        let n = reader
            .by_ref()
            .take((MAX_LSP_HEADER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut header_bytes)?;
        if n == 0 {
            return Ok(None);
        }
        if header_bytes.len() > MAX_LSP_HEADER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LSP header line exceeded 8 KiB",
            ));
        }
        lines_read += 1;
        let header = String::from_utf8(header_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let trimmed = header.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("Content-Length")
        {
            let parsed = val.trim().parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length integer")
            })?;
            if parsed > MAX_LSP_MESSAGE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Content-Length {parsed} exceeds {MAX_LSP_MESSAGE_BYTES} byte limit"),
                ));
            }
            content_len = Some(parsed);
        }
    }
    let Some(len) = content_len else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_lsp_message(writer: &mut impl Write, payload: &Value) -> io::Result<()> {
    let body =
        serde_json::to_vec(payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn frame_messages(msgs: &[Value]) -> Vec<u8> {
        let mut out = Vec::new();
        for m in msgs {
            write_lsp_message(&mut out, m).unwrap();
        }
        out
    }

    fn parse_framed_messages(raw: &[u8]) -> Vec<Value> {
        let mut cursor = Cursor::new(raw);
        let mut out = Vec::new();
        while let Some(msg) = read_lsp_message(&mut cursor).unwrap() {
            out.push(msg);
        }
        out
    }

    #[test]
    fn lsp_message_reader_enforces_size_cap_case_insensitivity_and_rejects_trailing_garbage() {
        let oversized = b"Content-Length: 99999999999\r\n\r\n{}";
        let err = read_lsp_message(&mut Cursor::new(oversized)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let valid_lower = b"content-length: 19\r\n\r\n{\"jsonrpc\":\"2.0\"}\r\n";
        let parsed = read_lsp_message(&mut Cursor::new(valid_lower))
            .unwrap()
            .unwrap();
        assert_eq!(parsed["jsonrpc"], "2.0");

        let smuggled = b"Content-Length: 14\r\n\r\n{\"a\":1}garbage";
        let err = read_lsp_message(&mut Cursor::new(smuggled)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn uri_percent_decoding_and_multiline_utf8_input_edit() {
        let p = uri_to_repo_path(
            "file:///Users/dev/my%20repo",
            "file:///Users/dev/my%20repo/src/caf%C3%A9.ts",
        )
        .unwrap();
        assert_eq!(p.as_str(), "src/café.ts");

        let old_src = "line0\nconst café = 1;\nline2\n";
        let new_src = "line0\nconst café = 42;\nline2\n";
        let edit = compute_input_edit(old_src, new_src);
        assert_eq!(edit.start_position.row, 1);
        assert_eq!(edit.old_end_position.row, 1);
        assert_eq!(edit.new_end_position.row, 1);
        assert!(edit.new_end_byte > edit.old_end_byte);
    }

    #[test]
    fn utf16_column_conversion_handles_multibyte_chars() {
        // "🦀" is 4 UTF-8 bytes and 2 UTF-16 code units.
        let line = "let x = \"🦀\"; eval(y);";
        // Byte index of `eval` is 15 (1-based col 16).
        let eval_byte_idx = line.find("eval").unwrap();
        let utf16 = byte_col_to_utf16(line, (eval_byte_idx + 1) as u32);
        // `let x = "` (9) + `🦀` (2 UTF-16) + `"; ` (3) = 14 UTF-16 code units (vs 16 UTF-8 bytes).
        assert_eq!(utf16, 14);
        assert_eq!(
            utf16_to_byte_col_1based(line, 14),
            (eval_byte_idx + 1) as u32
        );
    }

    #[test]
    fn cst_rules_and_iac_rules_fire_on_did_open_or_change() {
        let mut lsp = LspServerState::new("file:///repo", None);
        // Python CST rule H-PY-009 (yaml.load)
        let py = RepoPath::new("app.py").unwrap();
        let diags = lsp.did_open_or_change(py, "import yaml\ndata = yaml.load(raw)\n".into());
        assert!(
            diags.iter().any(|d| d.code == "H-PY-009"),
            "expected H-PY-009 CST rule on did_open_or_change, got {diags:?}"
        );
        assert_eq!(
            diags
                .iter()
                .find(|d| d.code == "H-PY-009")
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .category,
            "sast"
        );

        // Dockerfile IaC rule fires immediately on did_open_or_change
        let df = RepoPath::new("Dockerfile").unwrap();
        let df_diags = lsp.did_open_or_change(df, "FROM ubuntu:latest\nRUN id\n".into());
        assert!(
            !df_diags.is_empty(),
            "expected Dockerfile IaC diagnostic on did_open_or_change"
        );
        assert_eq!(df_diags[0].data.as_ref().unwrap().category, "iac");
    }

    #[test]
    fn code_action_handles_dockerfile_indentation_and_snippet_capabilities() {
        let mut lsp = LspServerState::new("file:///repo", None);
        let df = RepoPath::new("Dockerfile").unwrap();
        lsp.buffers
            .insert(df.clone(), "  FROM ubuntu:latest\n".into());

        // 3.17 fallback (no snippetEditSupport): plain text without ${1:reason}
        lsp.client_supports_snippets = false;
        let plain = lsp.suppression_code_action(&df, "H-DOCKER-001", 0);
        let text = plain["edit"]["changes"]["file:///repo/Dockerfile"][0]["newText"]
            .as_str()
            .unwrap();
        assert_eq!(text, "  # nosec H-DOCKER-001 -- justification\n");

        // 3.18 snippet edit
        lsp.client_supports_snippets = true;
        let snip = lsp.suppression_code_action(&df, "H-DOCKER-001", 0);
        let edit = &snip["edit"]["documentChanges"][0]["edits"][0];
        assert_eq!(edit["snippet"]["kind"], "snippet");
        assert_eq!(
            edit["snippet"]["value"],
            "  # nosec H-DOCKER-001 -- ${1:reason}\n"
        );

        let xml = RepoPath::new("mappers/UserMapper.xml").unwrap();
        lsp.buffers.insert(
            xml.clone(),
            "  <select id=\"q\">SELECT * FROM u</select>\n".into(),
        );
        let xml_act = lsp.suppression_code_action(&xml, "H-JAVA-001", 0);
        assert_eq!(
            xml_act["edit"]["documentChanges"][0]["edits"][0]["snippet"]["value"],
            "  <!-- #nosec H-JAVA-001 -- ${1:reason} -->\n"
        );

        let jf = RepoPath::new("Jenkinsfile").unwrap();
        lsp.buffers.insert(jf.clone(), "sh(params.CMD)\n".into());
        let jf_act = lsp.suppression_code_action(&jf, "H-GO-002", 0);
        assert_eq!(
            jf_act["edit"]["documentChanges"][0]["edits"][0]["snippet"]["value"],
            "// #nosec H-GO-002 -- ${1:reason}\n"
        );
    }

    #[test]
    fn stdio_loop_handles_initialize_hover_didclose_fouine_endpoints_and_method_not_found() {
        let tmp = std::env::temp_dir().join("fouine-lsp-test-ws");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(
            tmp.join("app.py"),
            "import yaml\ndef load_it(raw):\n    return yaml.load(raw)\n",
        )
        .unwrap();

        let root_uri = fs_path_to_uri(&tmp);
        let file_uri = format!("{root_uri}/app.py");

        let input = frame_messages(&[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "workspaceFolders": [{ "uri": root_uri, "name": "ws" }],
                    "capabilities": {
                        "workspace": { "workspaceEdit": { "documentChanges": true, "snippetEditSupport": true } }
                    }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "fouine/status" }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "fouine/findings",
                "params": { "query": "severity:medium OR rule:H-PY-009" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": { "uri": file_uri },
                    "position": { "line": 2, "character": 12 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "textDocument/inlayHint",
                "params": {
                    "textDocument": { "uri": file_uri },
                    "range": {
                        "start": { "line": 0, "character": 0 },
                        "end": { "line": 10, "character": 0 }
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "unknown/method"
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didClose",
                "params": { "textDocument": { "uri": file_uri } }
            }),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "fouine/rescan" }),
            json!({ "jsonrpc": "2.0", "id": 8, "method": "fouine/changes", "params": { "scope": "uncommitted" } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ]);

        let mut output = Vec::new();
        run_stdio_loop(
            &mut Cursor::new(input),
            &mut output,
            LspStartOptions::default(),
        )
        .unwrap();
        let msgs = parse_framed_messages(&output);

        let init = msgs.iter().find(|m| m["id"] == 1).unwrap();
        assert_eq!(
            init["result"]["capabilities"]["experimental"]["fouine"]["protocol"],
            1
        );
        let reqs = init["result"]["capabilities"]["experimental"]["fouine"]["requests"]
            .as_array()
            .unwrap();
        assert!(reqs.iter().any(|r| r == "fouine/changes"));
        let chg = msgs.iter().find(|m| m["id"] == 8).unwrap();
        assert!(chg["result"]["domains"].is_array());
        assert_eq!(init["result"]["capabilities"]["hoverProvider"], true);
        assert_eq!(init["result"]["capabilities"]["inlayHintProvider"], true);
        assert_eq!(
            init["result"]["capabilities"]["textDocumentSync"]["save"],
            true
        );

        let hints = msgs.iter().find(|m| m["id"] == 9).unwrap();
        assert!(hints["result"].is_array());

        let st = msgs.iter().find(|m| m["id"] == 2).unwrap();
        assert_eq!(st["result"]["state"], "ready");
        assert!(st["result"]["ruleCount"].as_u64().unwrap() >= 100);

        let findings = msgs.iter().find(|m| m["id"] == 3).unwrap();
        let arr = findings["result"]["findings"].as_array().unwrap();
        assert!(!arr.is_empty());
        assert_eq!(arr[0]["origin"], "local");
        assert_eq!(arr[0]["rule"], "H-PY-009");

        let hover = msgs.iter().find(|m| m["id"] == 4).unwrap();
        let md = hover["result"]["contents"]["value"].as_str().unwrap();
        assert!(md.contains("H-PY-009"));

        let unknown = msgs.iter().find(|m| m["id"] == 5).unwrap();
        assert_eq!(unknown["error"]["code"], -32601);

        let rescan = msgs.iter().find(|m| m["id"] == 6).unwrap();
        assert_eq!(rescan["result"]["state"], "ready");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn evaluate_workspace_emits_sparse_diagnostics_and_caches_secrets() {
        let tmp =
            std::env::temp_dir().join(format!("fouine-lsp-sparse-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("clean.go"), "package main\nfunc ok() {}\n").unwrap();
        fs::write(
            tmp.join("dirty.py"),
            "import yaml\ndef load_it(raw):\n    return yaml.load(raw)\n",
        )
        .unwrap();

        let root_uri = fs_path_to_uri(&tmp);
        let mut lsp = LspServerState::new(root_uri, None);
        let initial = lsp.index_workspace_from_disk();
        let clean = RepoPath::new("clean.go").unwrap();
        let dirty = RepoPath::new("dirty.py").unwrap();

        assert!(
            !initial.contains_key(&clean),
            "clean files should not emit empty diagnostic arrays: {initial:?}"
        );
        assert!(
            initial.get(&dirty).is_some_and(|d| !d.is_empty()),
            "dirty file should emit diagnostics: {initial:?}"
        );
        assert!(lsp.cached_secrets.contains_key(&clean));
        assert!(lsp.cached_secrets.contains_key(&dirty));

        // Fixing dirty.py should emit an empty diagnostic slice once to clear it, then omit it afterwards.
        fs::write(tmp.join("dirty.py"), "def load_it(raw):\n    return raw\n").unwrap();
        let cleared = lsp.index_workspace_from_disk();
        assert_eq!(cleared.get(&dirty).map(Vec::len), Some(0));
        assert!(!cleared.contains_key(&clean));

        let steady = lsp.index_workspace_from_disk();
        assert!(
            steady.is_empty(),
            "subsequent clean scan should emit no notifications: {steady:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn did_save_invalidates_callers_on_cross_file_struct_field_and_interface_changes() {
        let mut lsp = LspServerState::new("file:///workspace", None);
        let types_path = RepoPath::new("srv/types.go").unwrap();
        let handler_path = RepoPath::new("srv/handler.go").unwrap();

        let handler_src = r#"package srv

import "net/http"

func (s *Server) Handle(r *http.Request) {
    q := r.FormValue("q")
    s.store.Query("SELECT * FROM t WHERE q = '" + q + "'")
}
"#;
        // Initially `Server.store` is `*CacheStore` -> NOT a SQL sink!
        let types_v1 = r#"package srv

type CacheStore struct{}

type Server struct {
    store *CacheStore
}
"#;
        lsp.did_open_or_change(types_path.clone(), types_v1.into());
        lsp.did_open_or_change(handler_path.clone(), handler_src.into());
        let diags_v1 = lsp.did_save(&handler_path);
        assert!(
            !diags_v1
                .get(&handler_path)
                .is_some_and(|d| d.iter().any(|x| x.code == "H-GO-001")),
            "CacheStore receiver must not emit H-GO-001: {diags_v1:?}"
        );

        // Edit ONLY `srv/types.go` so `Server.store` becomes `*sql.DB` (handler.go untouched!).
        let types_v2 = r#"package srv

import "database/sql"

type Server struct {
    store *sql.DB
}
"#;
        lsp.did_open_or_change(types_path.clone(), types_v2.into());
        let diags_v2 = lsp.did_save(&types_path);
        assert!(
            diags_v2
                .get(&handler_path)
                .is_some_and(|d| d.iter().any(|x| x.code == "H-GO-001")),
            "changing Server.store to *sql.DB in types.go must invalidate handler.go on did_save: {diags_v2:?}"
        );
        assert!(lsp.last_scan_ms.is_some());
    }

    #[test]
    fn did_open_and_did_change_preserve_and_suppress_cross_file_squiggles() {
        let mut lsp = LspServerState::new("file:///workspace", None);
        let src_path = RepoPath::new("srv/handler.go").unwrap();
        let sink_path = RepoPath::new("srv/sink.go").unwrap();

        let handler_src = r#"package srv

import "net/http"

func Handle(r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    RunShell(cmd)
}
"#;
        let sink_src = r#"package srv

import "os/exec"

func RunShell(script string) {
    _ = exec.Command("sh", "-c", script)
}
"#;
        lsp.buffers.insert(src_path.clone(), handler_src.into());
        lsp.buffers.insert(sink_path.clone(), sink_src.into());
        let initial = lsp.evaluate_workspace_graph(false);
        assert!(
            initial
                .get(&sink_path)
                .is_some_and(|d| d.iter().any(|x| x.code == "H-GO-002")),
            "initial workspace graph must detect cross-file H-GO-002: {initial:?}"
        );

        // Simulating didChange / didOpen on sink_path without changing content must preserve cross-file H-GO-002.
        let preserved = lsp.did_open_or_change(sink_path.clone(), sink_src.into());
        assert!(
            preserved.iter().any(|d| d.code == "H-GO-002"),
            "did_open_or_change must preserve cross-file H-GO-002: {preserved:?}"
        );

        // Inserting `#nosec H-GO-002 -- reason` must suppress it immediately on did_open_or_change.
        let suppressed_src = r#"package srv

import "os/exec"

func RunShell(script string) {
    // #nosec H-GO-002 -- reviewed safe test fixture
    _ = exec.Command("sh", "-c", script)
}
"#;
        let after_suppress = lsp.did_open_or_change(sink_path.clone(), suppressed_src.into());
        assert!(
            !after_suppress.iter().any(|d| d.code == "H-GO-002"),
            "suppressing H-GO-002 inline must clear diagnostic immediately on didChange: {after_suppress:?}"
        );

        // Removing the inline suppression must restore the cross-file diagnostic immediately on didChange.
        let restored = lsp.did_open_or_change(sink_path.clone(), sink_src.into());
        assert!(
            restored.iter().any(|d| d.code == "H-GO-002"),
            "removing #nosec must restore cross-file H-GO-002 immediately on didChange: {restored:?}"
        );

        // Replacing or deleting the sink line itself must clear the stale cross-file diagnostic
        // immediately on didChange instead of sticking to the rewritten line.
        let rewritten_src = r#"package srv

import _ "os/exec"

func RunShell(script string) ([]byte, error) {
    return nil, nil
}
"#;
        let cleared = lsp.did_open_or_change(sink_path, rewritten_src.into());
        assert!(
            !cleared.iter().any(|d| d.code == "H-GO-002"),
            "rewriting sink line to return nil, nil must clear stale H-GO-002 on didChange: {cleared:?}"
        );
    }

    #[test]
    fn did_close_unchanged_buffer_skips_rescan_and_preserves_last_scan_ms() {
        let tmp = std::env::temp_dir().join(format!(
            "fouine-lsp-did-close-noop-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("clean.go");
        fs::write(&file, "package main\nfunc ok() {}\n").unwrap();

        let root_uri = fs_path_to_uri(&tmp);
        let mut lsp = LspServerState::new(root_uri, None);
        lsp.index_workspace_from_disk();
        lsp.last_scan_ms = Some(777);

        let clean = RepoPath::new("clean.go").unwrap();
        lsp.open_buffers.insert(clean.clone());
        let close_diags = lsp.did_close(&clean);
        assert!(
            close_diags.is_empty(),
            "closing an unchanged buffer must not trigger a rescan: {close_diags:?}"
        );
        assert_eq!(
            lsp.last_scan_ms,
            Some(777),
            "closing an unchanged buffer must preserve last_scan_ms"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn handle_watched_files_ignores_build_gitignored_and_nested_repo_files() {
        let tmp = std::env::temp_dir().join(format!(
            "fouine-lsp-watched-ignore-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join("out-test")).unwrap();
        fs::create_dir_all(tmp.join("target/debug")).unwrap();
        fs::create_dir_all(tmp.join("nested/.git")).unwrap();
        fs::write(tmp.join(".gitignore"), "out-test/\n").unwrap();
        fs::write(tmp.join("src/main.go"), "package main\nfunc main() {}\n").unwrap();
        fs::write(tmp.join("out-test/gen.js"), "console.log(1);\n").unwrap();
        fs::write(tmp.join("target/debug/build.rs"), "fn main() {}\n").unwrap();
        fs::write(tmp.join("nested/sub.go"), "package sub\n").unwrap();

        let root_uri = fs_path_to_uri(&tmp);
        let mut lsp = LspServerState::new(root_uri.clone(), None);
        lsp.index_workspace_from_disk();
        assert_eq!(lsp.buffers.len(), 1);
        lsp.last_scan_ms = Some(555);

        let watched = lsp.handle_watched_files(&[
            (format!("{root_uri}/out-test/gen.js"), 1),
            (format!("{root_uri}/target/debug/build.rs"), 1),
            (format!("{root_uri}/nested/sub.go"), 1),
        ]);
        assert!(watched.is_empty());
        assert_eq!(lsp.buffers.len(), 1);
        assert_eq!(lsp.last_scan_ms, Some(555));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lsp_evaluates_precompiled_top_level_regex_rules_with_zero_default_pack_overhead() {
        assert!(
            !CompiledRulePack::embedded_default().has_top_level_regex_rules(),
            "embedded default rulepack must have zero top-level pattern-regex overhead"
        );

        let yaml = r#"rules:
  - id: custom/rust-transmute
    languages: [rust]
    severity: WARNING
    message: transmute usage
    metadata:
      cwe: ["CWE-704"]
    pattern-regex: '\b(?:core::mem::|std::mem::)?transmute\b'
  - id: custom/cpp-legacy-api
    languages: [c, cpp]
    severity: WARNING
    message: legacy api in header
    metadata:
      cwe: ["CWE-676"]
    pattern-regex: '\blegacy_unsafe_api\b'
"#;
        let pack = CompiledRulePack::compile_yaml_documents(&[("custom.yaml", yaml)]).unwrap();
        assert!(pack.has_top_level_regex_rules());

        let mut lsp = LspServerState::new("file:///ws", None);
        lsp.pack = pack;
        let rs_diags = lsp.did_open_or_change(
            RepoPath::new("src/lib.rs").unwrap(),
            "pub fn f(x: u64) -> [u8; 8] { unsafe { std::mem::transmute(x) } }\n".into(),
        );
        assert!(
            rs_diags.iter().any(|d| d.code == "custom/rust-transmute"),
            "expected live pattern-regex diagnostic on .rs buffer: {rs_diags:?}"
        );

        let h_diags = lsp.did_open_or_change(
            RepoPath::new("include/api.h").unwrap(),
            "void f(void) { legacy_unsafe_api(); }\n".into(),
        );
        assert_eq!(
            h_diags
                .iter()
                .filter(|d| d.code == "custom/cpp-legacy-api")
                .count(),
            1,
            "dual [c, cpp] pattern-regex rule on .h header must fire once cleanly: {h_diags:?}"
        );
    }

    #[test]
    fn quick_fix_placeholder_reason_keeps_finding_open_and_emits_h_meta_001() {
        let mut lsp = LspServerState::new("file:///ws", None);
        lsp.pack = CompiledRulePack::embedded_default();
        let path = RepoPath::new("internal/server/cleanup.go").unwrap();

        let with_placeholder = "package server\n\nimport \"os\"\n\nfunc f() {\n\tslot := os.Getenv(\"SLOT\")\n\t// #nosec H-GO-003 -- reason\n\tdefer func() { _ = os.RemoveAll(slot) }()\n}\n";
        let diags = lsp.did_open_or_change(path.clone(), with_placeholder.into());
        let meta = diags
            .iter()
            .find(|d| d.code == "H-META-001")
            .expect("placeholder `-- reason` must emit H-META-001");
        assert_eq!(meta.range.start.line, 6);
        assert_eq!(meta.range.start.character, 1, "skip leading tab");
        assert_eq!(meta.range.end.line, 6);
        assert!(meta.range.end.character > meta.range.start.character);
        assert!(
            diags.iter().any(|d| d.code == "H-GO-003"),
            "placeholder `-- reason` must NOT suppress H-GO-003: {diags:?}"
        );

        let with_real_reason = "package server\n\nimport \"os\"\n\nfunc f() {\n\tslot := os.Getenv(\"SLOT\")\n\t// #nosec H-GO-003 -- best-effort temp dir cleanup\n\tdefer func() { _ = os.RemoveAll(slot) }()\n}\n";
        let resolved = lsp.did_open_or_change(path, with_real_reason.into());
        assert!(
            !resolved.iter().any(|d| d.code == "H-META-001"),
            "real justification must clear H-META-001: {resolved:?}"
        );
        assert!(
            !resolved.iter().any(|d| d.code == "H-GO-003"),
            "real justification must suppress H-GO-003: {resolved:?}"
        );
    }

    #[test]
    fn suppression_inlay_hints_and_hovers_cover_directives_and_suppressed_code() {
        let mut lsp = LspServerState::new("file:///ws", None);
        lsp.pack = CompiledRulePack::embedded_default();
        let path = RepoPath::new("internal/server/cleanup.go").unwrap();
        let rule_name = lsp
            .pack
            .rule_by_id("H-GO-003")
            .expect("H-GO-003 in embedded pack")
            .name
            .clone();

        // (a) Active suppression with real reason + (j) hover on suppressed code + (l) directive line columns.
        let src = "package server\n\nimport \"os\"\n\nfunc f() {\n\tslot := os.Getenv(\"SLOT\")\n\t// #nosec H-GO-003 -- best-effort temp dir cleanup\n\tdefer func() { _ = os.RemoveAll(slot) }()\n}\n";
        lsp.did_open_or_change(path.clone(), src.into());

        let hints = lsp.inlay_hints(&path, 0, 20);
        let arr = hints.as_array().expect("inlay hints must be an array");
        assert_eq!(arr.len(), 1, "expected 1 inlay hint: {arr:?}");
        let h = &arr[0];
        let dir_line = line_at_0based(src, 6).unwrap();
        let id_end_byte = dir_line.find("H-GO-003").unwrap() + "H-GO-003".len();
        assert_eq!(h["position"]["line"], 6);
        assert_eq!(
            h["position"]["character"],
            byte_col_to_utf16(dir_line, (id_end_byte + 1) as u32)
        );
        let label = h["label"].as_str().unwrap();
        assert!(
            label.contains(&rule_name),
            "label missing rule name: {label}"
        );
        assert!(label.contains('🛡'), "label missing security icon: {label}");
        assert!(
            !label.contains("no match"),
            "active suppression should match: {label}"
        );
        let tooltip = h["tooltip"]["value"].as_str().unwrap();
        assert!(tooltip.contains("best-effort temp dir cleanup"));

        // (f) Hover over the rule ID on line 6.
        let id_col = byte_col_to_utf16(dir_line, (dir_line.find("H-GO-003").unwrap() + 2) as u32);
        let id_hover = lsp.hover_at(&path, 6, id_col);
        let id_md = id_hover["contents"]["value"].as_str().unwrap();
        assert!(id_md.contains("Suppressed"));
        assert!(id_md.contains("Reason:"));
        assert!(id_md.contains("best-effort temp dir cleanup"));

        // (l) Hovering leading tab on directive line returns null; hovering `#nosec` returns the card.
        assert!(lsp.hover_at(&path, 6, 0).is_null());
        let kw_col = byte_col_to_utf16(dir_line, (dir_line.find("#nosec").unwrap() + 2) as u32);
        let kw_hover = lsp.hover_at(&path, 6, kw_col);
        assert!(
            kw_hover["contents"]["value"]
                .as_str()
                .unwrap()
                .contains("H-GO-003")
        );

        // (j) Hovering the suppressed code on line 7 (inside finding span) shows Suppressed card + Directive line.
        let sup_f = lsp
            .last_findings
            .iter()
            .find(|f| {
                f.path == path
                    && f.rule_id.as_str() == "H-GO-003"
                    && f.suppression.is_some()
                    && f.region.start_line == 8
            })
            .expect("suppressed H-GO-003 finding must be retained on line 8 (1-based)");
        let target_line = line_at_0based(src, 7).unwrap();
        let inside_col = byte_col_to_utf16(target_line, sup_f.region.start_column);
        let code_hover = lsp.hover_at(&path, 7, inside_col);
        let code_md = code_hover["contents"]["value"].as_str().unwrap();
        assert!(
            code_md.contains("Suppressed"),
            "code hover missing Suppressed: {code_md}"
        );
        assert!(
            code_md.contains("H-GO-003"),
            "code hover missing rule id: {code_md}"
        );
        assert!(
            code_md.contains("best-effort temp dir cleanup"),
            "code hover missing reason: {code_md}"
        );
        assert!(
            code_md.contains("**Directive:** line 7"),
            "code hover missing directive line: {code_md}"
        );

        // (k) Outside the finding span on line 7 returns null (only when the span doesn't cover col 0).
        if sup_f.region.start_column > 1 {
            assert!(lsp.hover_at(&path, 7, 0).is_null());
        }
        // Hover on plain code (line 0) remains null.
        assert!(lsp.hover_at(&path, 0, 0).is_null());

        // (b) Stale directive on a line with no finding shows `· no match`.
        let stale =
            "package server\n\n// #nosec H-GO-003 -- stale cleanup comment\nfunc noop() {}\n";
        lsp.did_open_or_change(path.clone(), stale.into());
        let stale_hints = lsp.inlay_hints(&path, 0, 10);
        let stale_label = stale_hints[0]["label"].as_str().unwrap();
        assert!(
            stale_label.contains("· no match"),
            "expected stale suffix: {stale_label}"
        );

        // (c) Mixed foreign + Fouine ID emits exactly 1 hint.
        let mixed =
            "package server\n\n// #nosec G104 H-GO-003 -- foreign plus fouine\nfunc noop() {}\n";
        lsp.did_open_or_change(path.clone(), mixed.into());
        assert_eq!(lsp.inlay_hints(&path, 0, 10).as_array().unwrap().len(), 1);

        // (d) Multiple Fouine IDs emit 2 hints.
        let multi =
            "package server\n\n// fouine:disable H-GO-002 H-GO-003 -- two rules\nfunc noop() {}\n";
        lsp.did_open_or_change(path.clone(), multi.into());
        assert_eq!(lsp.inlay_hints(&path, 0, 10).as_array().unwrap().len(), 2);

        // (e) Directive inside a string literal emits no hint.
        let in_str = "package server\n\nconst s = `// #nosec H-GO-003 -- inside string`\n";
        lsp.did_open_or_change(path.clone(), in_str.into());
        assert_eq!(lsp.inlay_hints(&path, 0, 10).as_array().unwrap().len(), 0);

        // (g) + (m) Markdown escaping in tooltip AND suppressed-code hover card.
        let md_src = "package server\n\nimport \"os\"\n\nfunc f() {\n\tslot := os.Getenv(\"SLOT\")\n\t// #nosec H-GO-003 -- check `x` *y* <img>\n\tdefer func() { _ = os.RemoveAll(slot) }()\n}\n";
        lsp.did_open_or_change(path.clone(), md_src.into());
        let md_hints = lsp.inlay_hints(&path, 0, 20);
        let md_tooltip = md_hints[0]["tooltip"]["value"].as_str().unwrap();
        assert!(
            md_tooltip.contains(r"\`x\` \*y\* \<img\>"),
            "tooltip did not escape markdown: {md_tooltip}"
        );
        let md_sup_f = lsp
            .last_findings
            .iter()
            .find(|f| f.path == path && f.rule_id.as_str() == "H-GO-003" && f.suppression.is_some())
            .unwrap();
        let md_line = line_at_0based(md_src, 7).unwrap();
        let md_col = byte_col_to_utf16(md_line, md_sup_f.region.start_column);
        let md_code_hover = lsp.hover_at(&path, 7, md_col);
        let md_code_val = md_code_hover["contents"]["value"].as_str().unwrap();
        assert!(
            md_code_val.contains(r"\`x\` \*y\* \<img\>"),
            "suppressed-code hover did not escape markdown: {md_code_val}"
        );

        // (i) Multibyte UTF-8 / surrogate-pair char before directive computes exact UTF-16 column.
        let utf_src =
            "package server\n\nconst msg = \"🚀 café\" // #nosec H-GO-003 -- multibyte prefix\n";
        lsp.did_open_or_change(path.clone(), utf_src.into());
        let utf_hints = lsp.inlay_hints(&path, 0, 10);
        let utf_line = line_at_0based(utf_src, 2).unwrap();
        let expected_end = utf_line.find("H-GO-003").unwrap() + "H-GO-003".len();
        let expected_utf16 = utf_line[..expected_end].encode_utf16().count() as u32;
        assert_eq!(utf_hints[0]["position"]["character"], expected_utf16);
    }
}
