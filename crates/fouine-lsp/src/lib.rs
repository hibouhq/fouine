#![forbid(unsafe_code)]

use std::{
    io::{self, BufRead, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tree_sitter::{InputEdit, Parser, Point, Tree};

use fouine_core::{CallableId, ContentDigest, DetMap, DetSet, FuelLimits, RepoPath};
use fouine_iac::analyze_iac_workspace;
use fouine_ir::{CallableSummary, ExtractionInput, LanguageFrontend, UnitFacts};
use fouine_lang_go::GoFrontend;
use fouine_lang_java::JavaFrontend;
use fouine_lang_python::PythonFrontend;
use fouine_lang_rust::RustFrontend;
use fouine_lang_ts::TypeScriptFrontend;
use fouine_rules::CompiledRulePack;
use fouine_scheduler::{ResourceBudget, ResourceProfile};
use fouine_taint::{
    Finding, FindingSeverity, NoopSummaryCache, SymbolGraph, TaintSolveOutput, condense_scc_dag,
    solve_scc, solve_taint_summaries, stitch_findings,
};
use fouine_worker::ScanConfig;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LspDiagnostic {
    pub range: LspRange,
    pub severity: u8,
    pub code: String,
    pub source: String,
    pub message: String,
    pub related_information: Vec<LspRelatedInfo>,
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

/// Demand-driven two-speed incremental LSP engine (`ADR-009`):
/// - **Tier A (`did_open_or_change`)**: incremental `Tree::edit` CST parse + single-file check
/// - **Tier B (`did_save`)**: re-extracts only dirty files, checks `CallableIr` & `CallableSummary`
///   early cutoff, and re-solves ONLY the reverse-caller SCC cone (leaving unrelated files untouched!)
/// - Uncommitted buffers NEVER leave the developer's machine and remote CAS is strictly read-only.
pub struct LspServerState {
    pub root_uri: String,
    pub buffers: DetMap<RepoPath, String>,
    pub trees: DetMap<RepoPath, Tree>,
    pub cached_units: DetMap<RepoPath, (ContentDigest, UnitFacts)>,
    pub cached_ir_digests: DetMap<CallableId, ContentDigest>,
    pub cached_summaries: DetMap<CallableId, CallableSummary>,
    pub last_diagnostics: DetMap<RepoPath, Vec<LspDiagnostic>>,
    pub pack: CompiledRulePack,
    pub config: ScanConfig,
    pub stats: LspIncrementalStats,
}

impl LspServerState {
    pub fn new(root_uri: impl Into<String>, cache_dir: Option<PathBuf>) -> Self {
        let base = ResourceBudget::detect().unwrap_or(ResourceBudget {
            jobs: 2,
            max_memory_bytes: Some(512 * 1024 * 1024),
        });
        Self {
            root_uri: root_uri.into(),
            buffers: DetMap::new(),
            trees: DetMap::new(),
            cached_units: DetMap::new(),
            cached_ir_digests: DetMap::new(),
            cached_summaries: DetMap::new(),
            last_diagnostics: DetMap::new(),
            pack: CompiledRulePack::builtin_default(),
            config: ScanConfig {
                budget: base.apply_profile(ResourceProfile::IdeBackground),
                cache_dir,
                ..Default::default()
            },
            stats: LspIncrementalStats::default(),
        }
    }

    /// Tier-A fast keystroke path (`textDocument/didChange`): incrementally edits `Tree` via
    /// `Tree::edit`, updates ONLY this file's `UnitFacts`, and emits fast single-file diagnostics
    /// without touching any other file in the workspace.
    pub fn did_open_or_change(&mut self, path: RepoPath, text: String) -> Vec<LspDiagnostic> {
        let old_text = self.buffers.get(&path).map(String::as_str).unwrap_or("");
        if let Some(ts_lang) = ts_language_for(&path) {
            let mut parser = Parser::new();
            if parser.set_language(&ts_lang).is_ok() {
                let new_tree = if let Some(mut old_tree) = self.trees.remove(&path) {
                    old_tree.edit(&compute_input_edit(old_text, &text));
                    self.stats.incremental_tree_edits += 1;
                    parser.parse(&text, Some(&old_tree))
                } else {
                    parser.parse(&text, None)
                };
                if let Some(t) = new_tree {
                    self.trees.insert(path.clone(), t);
                }
            }
        }

        self.buffers.insert(path.clone(), text.clone());
        let unit = self.refresh_single_unit(&path, &text);

        // Tier-A single-file evaluation (zero untouched files scanned!).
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
        let ast_meta = self.pack.ast_rule_meta();
        let findings = stitch_findings(
            &units,
            &single_src,
            &graph,
            &solved,
            &self.pack.taint_specs,
            &ast_meta,
        );
        let diags: Vec<LspDiagnostic> = findings
            .iter()
            .filter(|f| f.suppression.is_none())
            .map(|f| finding_to_lsp_diagnostic(&self.root_uri, f))
            .collect();
        self.last_diagnostics.insert(path, diags.clone());
        diags
    }

    /// Tier-B graph path (`textDocument/didSave`):
    /// 1. Re-extracts ONLY files whose buffer content changed (100% cache hit on untouched files).
    /// 2. Identifies callables whose `CallableIr` digest changed or whose call target set changed.
    /// 3. Re-solves ONLY the affected SCCs + reverse-caller cone with automatic early cutoff when
    ///    a recomputed summary's digest equals the previous revision!
    pub fn did_save(&mut self, _saved_path: &RepoPath) -> DetMap<RepoPath, Vec<LspDiagnostic>> {
        // Prune deleted buffers from cached_units.
        let active_paths: DetSet<RepoPath> = self.buffers.keys().cloned().collect();
        self.cached_units.retain(|p, _| active_paths.contains(p));

        // Refresh only changed code files.
        let mut code_units: Vec<UnitFacts> = Vec::new();
        let buf_snapshot: Vec<(RepoPath, String)> = self
            .buffers
            .iter()
            .map(|(p, s)| (p.clone(), s.clone()))
            .collect();
        for (p, src) in &buf_snapshot {
            if frontend_for(p).is_some() {
                code_units.push(self.refresh_single_unit(p, src));
            }
        }

        // Refresh IaC units.
        let known = self.pack.known_rule_ids();
        let mut units = code_units;
        let mut iac_units = analyze_iac_workspace(&self.buffers, self.config.limits, Some(&known));
        self.pack.evaluate_iac_graph_rules(&mut iac_units);
        units.append(&mut iac_units);
        units.sort_by(|a, b| a.path.cmp(&b.path));

        let graph = SymbolGraph::build(&units, self.config.limits.max_dispatch_targets);
        let sccs = condense_scc_dag(&graph);

        // Build reverse call graph `callee -> callers` for cone propagation.
        let mut reverse_edges: DetMap<CallableId, DetSet<CallableId>> = DetMap::new();
        for (&caller, callees) in &graph.call_edges {
            for &callee in callees {
                reverse_edges.entry(callee).or_default().insert(caller);
            }
        }

        // Seed dirty set with callables whose IR changed, are newly added, or call a removed/added target.
        let mut dirty: DetSet<CallableId> = DetSet::new();
        let live_cids: DetSet<CallableId> = graph.callables.keys().copied().collect();
        let mut removed_cids: Vec<CallableId> = Vec::new();
        for &old_cid in self.cached_ir_digests.keys() {
            if !live_cids.contains(&old_cid) {
                removed_cids.push(old_cid);
            }
        }
        for old_cid in removed_cids {
            self.cached_ir_digests.remove(&old_cid);
            self.cached_summaries.remove(&old_cid);
            // Any remaining callable might have dispatched to a removed subtype; mark graph dirty safely.
            dirty.extend(live_cids.iter().copied());
        }

        for (&cid, (_, ir)) in &graph.callables {
            let ir_digest = ir.semantic_digest();
            let ir_changed = self.cached_ir_digests.get(&cid) != Some(&ir_digest);
            let missing_summary = !self.cached_summaries.contains_key(&cid);
            if ir_changed || missing_summary {
                dirty.insert(cid);
                // If this is a newly added callable, any caller dispatching to its method name must re-check!
                if missing_summary && let Some(callers) = reverse_edges.get(&cid) {
                    dirty.extend(callers.iter().copied());
                }
                self.cached_ir_digests.insert(cid, ir_digest);
            }
        }

        // Walk SCCs in bottom-up topological order, solving ONLY dirty SCCs and propagating
        // into reverse callers ONLY when a summary digest actually changes (early cutoff!).
        let mut recomputed_callables = 0usize;
        let mut any_early_cutoff = false;
        let mut skipped_files = Vec::new();

        for scc in &sccs {
            let scc_dirty = scc.members.iter().any(|cid| dirty.contains(cid));
            if !scc_dirty {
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
                } else if let Some(callers) = reverse_edges.get(&cid) {
                    for &caller in callers {
                        dirty.insert(caller);
                    }
                }
                self.cached_summaries.insert(cid, new_summary);
            }
        }

        if any_early_cutoff || (recomputed_callables == 0 && !graph.callables.is_empty()) {
            self.stats.early_cutoff_saves += 1;
        }
        self.stats.last_cone_recomputed_callables = recomputed_callables;

        let solved = TaintSolveOutput {
            summaries: self
                .cached_summaries
                .iter()
                .filter(|(cid, _)| live_cids.contains(cid))
                .map(|(cid, s)| (*cid, s.clone()))
                .collect(),
            summary_keys: DetMap::new(),
            stats: Default::default(),
            skipped_files,
        };

        let ast_meta = self.pack.ast_rule_meta();
        let findings = stitch_findings(
            &units,
            &self.buffers,
            &graph,
            &solved,
            &self.pack.taint_specs,
            &ast_meta,
        );

        let mut by_file: DetMap<RepoPath, Vec<LspDiagnostic>> = DetMap::new();
        for p in self.buffers.keys() {
            by_file.insert(p.clone(), Vec::new());
        }
        for f in &findings {
            if f.suppression.is_some() {
                continue;
            }
            by_file
                .entry(f.path.clone())
                .or_default()
                .push(finding_to_lsp_diagnostic(&self.root_uri, f));
        }
        self.last_diagnostics = by_file.clone();
        by_file
    }

    fn refresh_single_unit(&mut self, path: &RepoPath, text: &str) -> UnitFacts {
        let digest = ContentDigest::hash(
            "fouine.lsp-buf.v1",
            &[
                text.as_bytes(),
                self.pack.taint_model_pack_digest.as_bytes(),
            ],
        );
        if let Some((cached_digest, facts)) = self.cached_units.get(path)
            && *cached_digest == digest
        {
            self.stats.unit_cache_hits += 1;
            return facts.clone();
        }
        if let Some(frontend) = frontend_for(path) {
            let known = self.pack.known_rule_ids();
            let lang_models = self.pack.taint_models.for_language(frontend.language_id());
            let facts = frontend.extract_unit_facts(&ExtractionInput {
                path,
                normalized_source: text,
                limits: FuelLimits::default(),
                known_rule_ids: Some(&known),
                taint_models: lang_models,
            });
            self.cached_units
                .insert(path.clone(), (digest, facts.clone()));
            return facts;
        }
        UnitFacts {
            file_id: fouine_core::FileId::from_path(path),
            path: path.clone(),
            language: fouine_ir::LanguageId::Unknown,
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

    /// Generates an LSP 3.18 snippet quick-fix for `#nosec <ID> -- ${1:reason}` (`ADR-009 §4`).
    pub fn suppression_code_action(
        &self,
        path: &RepoPath,
        rule_id: &str,
        line_0_based: u32,
    ) -> Value {
        let comment_prefix = match path.extension() {
            Some("yaml" | "yml" | "tpl" | "tf" | "tfvars" | "py") => "# nosec",
            _ => "// #nosec",
        };
        let snippet = format!("{comment_prefix} {rule_id} -- ${{1:reason}}\n");
        json!({
            "title": format!("Suppress {rule_id} with justification (#nosec)"),
            "kind": "quickfix",
            "edit": {
                "changes": {
                    format!("{}/{}", self.root_uri.trim_end_matches('/'), path.as_str()): [{
                        "range": {
                            "start": { "line": line_0_based, "character": 0 },
                            "end": { "line": line_0_based, "character": 0 }
                        },
                        "newText": snippet
                    }]
                }
            }
        })
    }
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
        _ => None,
    }
}

fn frontend_for(path: &RepoPath) -> Option<Box<dyn LanguageFrontend>> {
    match path.extension()? {
        "java" | "xml" => Some(Box::new(JavaFrontend)),
        "go" => Some(Box::new(GoFrontend)),
        "rs" => Some(Box::new(RustFrontend)),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Box::new(TypeScriptFrontend)),
        "py" => Some(Box::new(PythonFrontend)),
        _ => None,
    }
}

pub fn finding_to_lsp_diagnostic(root_uri: &str, f: &Finding) -> LspDiagnostic {
    let severity = match f.severity {
        FindingSeverity::Error => 1,
        FindingSeverity::Warning => 2,
        FindingSeverity::Note => 3,
    };
    let cwe_tag = f
        .cwe_ids
        .first()
        .map(|c| format!("[CWE-{c}] "))
        .unwrap_or_default();
    let related_information = f
        .code_flow
        .iter()
        .map(|step| LspRelatedInfo {
            location: LspLocation {
                uri: format!("{}/{}", root_uri.trim_end_matches('/'), step.path.as_str()),
                range: LspRange {
                    start: LspPosition {
                        line: step.region.start_line.saturating_sub(1),
                        character: step.region.start_column.saturating_sub(1),
                    },
                    end: LspPosition {
                        line: step.region.end_line.saturating_sub(1),
                        character: step.region.end_column.saturating_sub(1),
                    },
                },
            },
            message: step.message.clone(),
        })
        .collect();

    LspDiagnostic {
        range: LspRange {
            start: LspPosition {
                line: f.region.start_line.saturating_sub(1),
                character: f.region.start_column.saturating_sub(1),
            },
            end: LspPosition {
                line: f.region.end_line.saturating_sub(1),
                character: f.region.end_column.saturating_sub(1),
            },
        },
        severity,
        code: f.rule_id.as_str().to_string(),
        source: "fouine".into(),
        message: format!("{cwe_tag}{} ({}): {}", f.rule_id, f.rule_name, f.message),
        related_information,
    }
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
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut state = LspServerState::new("file://", cache_dir);
    state.pack = pack;

    while let Some(msg) = read_lsp_message(&mut reader)? {
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(root) = msg
                    .get("params")
                    .and_then(|p| p.get("rootUri"))
                    .and_then(|u| u.as_str())
                {
                    state.root_uri = root.to_string();
                }
                if let Some(req_id) = id {
                    write_lsp_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "capabilities": {
                                    "textDocumentSync": 1,
                                    "codeActionProvider": true
                                },
                                "serverInfo": {
                                    "name": "fouine",
                                    "version": env!("CARGO_PKG_VERSION")
                                }
                            }
                        }),
                    )?;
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
                    let diags = state.did_open_or_change(rp, text.to_string());
                    publish_diagnostics(&mut writer, uri, &diags)?;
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
                    let diags = state.did_open_or_change(rp, text.to_string());
                    publish_diagnostics(&mut writer, uri, &diags)?;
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
                        let file_uri =
                            format!("{}/{}", state.root_uri.trim_end_matches('/'), p.as_str());
                        publish_diagnostics(&mut writer, &file_uri, &diags)?;
                    }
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
                            if let Some(code) = d.get("code").and_then(|c| c.as_str()) {
                                let line = d
                                    .get("range")
                                    .and_then(|r| r.get("start"))
                                    .and_then(|s| s.get("line"))
                                    .and_then(|l| l.as_u64())
                                    .unwrap_or(0) as u32;
                                actions.push(state.suppression_code_action(&rp, code, line));
                            }
                        }
                    }
                    write_lsp_message(
                        &mut writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": actions }),
                    )?;
                }
            }
            "shutdown" => {
                if let Some(req_id) = id {
                    write_lsp_message(
                        &mut writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": null }),
                    )?;
                }
            }
            "exit" => break,
            _ => {}
        }
    }
    Ok(())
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

    #[test]
    fn lsp_message_reader_enforces_size_cap_case_insensitivity_and_rejects_trailing_garbage() {
        // 1. Oversized Content-Length must fail before allocating!
        let oversized = b"Content-Length: 99999999999\r\n\r\n{}";
        let err = read_lsp_message(&mut Cursor::new(oversized)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Lowercase `content-length:` header is accepted per HTTP/LSP spec.
        let valid_lower = b"content-length: 19\r\n\r\n{\"jsonrpc\":\"2.0\"}\r\n";
        let parsed = read_lsp_message(&mut Cursor::new(valid_lower))
            .unwrap()
            .unwrap();
        assert_eq!(parsed["jsonrpc"], "2.0");

        // 3. Trailing garbage inside declared Content-Length body (`{"a":1}garbage`) is rejected!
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
}
