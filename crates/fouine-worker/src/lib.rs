#![forbid(unsafe_code)]

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};

use fouine_cache::{CacheManifest, LocalCas, StatEntry};
use fouine_core::{ContentDigest, DetMap, FuelLimits, RepoPath, normalize_newlines};
use fouine_iac::analyze_iac_workspace;
use fouine_ir::{AstFindingCandidate, ExtractionInput, LanguageFrontend, UnitFacts};
use fouine_lang_go::GoFrontend;
use fouine_lang_java::JavaFrontend;
use fouine_lang_python::PythonFrontend;
use fouine_lang_rust::RustFrontend;
use fouine_lang_ts::TypeScriptFrontend;
use fouine_rules::{CompiledRulePack, IgnoreEntry, apply_repo_ignores, glob_matches};
use fouine_sarif::{
    HibouCoverage, RulepackProvenance, SarifBuildInput, SarifLog, ScanNotification,
};
use fouine_scheduler::{BackpressureController, ResourceBudget, WorkItem, run_lpt_stage1};
use fouine_taint::{
    Finding, NoopSummaryCache, SummaryCache, SummarySolveStats, SymbolGraph,
    solve_taint_summaries_with_jobs, stitch_findings,
};
use serde::{Deserialize, Serialize};

pub const ENGINE_IR_VERSION: &str = "fouine.ir.v1";

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub budget: ResourceBudget,
    pub limits: FuelLimits,
    pub cache_dir: Option<PathBuf>,
    pub scip_index: Option<PathBuf>,
    pub force_spill: bool,
    pub debug_disable_prefilter: bool,
    pub engine_version: String,
    pub base_commit_sha: Option<String>,
    pub exclude_paths: Vec<String>,
    pub ignores: Vec<IgnoreEntry>,
    pub reference_date: Option<String>,
    pub rulepacks: Vec<RulepackProvenance>,
    pub extra_notifications: Vec<ScanNotification>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            budget: ResourceBudget {
                jobs: 4,
                max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
            },
            limits: FuelLimits::default(),
            cache_dir: None,
            scip_index: None,
            force_spill: false,
            debug_disable_prefilter: false,
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            base_commit_sha: None,
            exclude_paths: Vec::new(),
            ignores: Vec::new(),
            reference_date: None,
            rulepacks: Vec::new(),
            extra_notifications: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanOutput {
    pub sarif: SarifLog,
    pub findings: Vec<Finding>,
    pub notifications: Vec<ScanNotification>,
    pub units: Vec<UnitFacts>,
    pub stats: SummarySolveStats,
    pub total_units: usize,
    pub recomputed_units: usize,
    pub cached_units: usize,
    pub iac_units: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedWorkspaceScan {
    findings: Vec<Finding>,
    notifications: Vec<ScanNotification>,
    total_units: usize,
    code_units: usize,
    iac_units: usize,
    total_sccs: usize,
}

/// Deterministic shard assignment (`ADR-006 §3.1`): balances byte volume across `shard_total`
/// workers with zero coordinator RPC required.
pub fn consistent_shard(path: &RepoPath, shard_total: usize) -> usize {
    if shard_total <= 1 {
        return 0;
    }
    let digest = ContentDigest::hash("fouine.shard.v1", &[path.as_str().as_bytes()]);
    let n = u64::from_be_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"));
    (n as usize) % shard_total
}

/// Loads all eligible source & IaC files under `root`, normalizing `\r\n` -> `\n` (`ADR-002 §3.2`).
pub fn load_workspace_files(root: &Path) -> io::Result<DetMap<RepoPath, String>> {
    load_workspace_files_filtered(root, &[], &[])
}

/// Collects eligible `(RepoPath, PathBuf)` entries under `root` respecting `.gitignore` / `.fouineignore`
/// and `exclude_globs`, without reading file contents (`3.1` `StatCache` fast path).
fn collect_workspace_file_paths(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
) -> io::Result<Vec<(RepoPath, PathBuf)>> {
    let mut out = Vec::new();
    let mut ignore_rules = Vec::new();
    load_ignore_files_in_dir(root, root, &mut ignore_rules);
    if targets.is_empty() {
        walk_dir_paths(root, root, exclude_globs, &ignore_rules, &mut out)?;
        return Ok(out);
    }

    for target in targets {
        let abs = if target.is_absolute() {
            target.clone()
        } else {
            root.join(target)
        };
        if abs.is_dir() {
            walk_dir_paths(root, &abs, exclude_globs, &ignore_rules, &mut out)?;
        } else if abs.is_file() {
            collect_single_file_path(root, &abs, exclude_globs, &ignore_rules, &mut out);
        }
    }
    Ok(out)
}

/// Loads eligible files under `root` restricted to optional `targets` and excluding `exclude_globs`
/// (`ADR-014 §4.5` multi-target `-- <targets...>` + repeatable `--exclude=<glob>`).
pub fn load_workspace_files_filtered(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
) -> io::Result<DetMap<RepoPath, String>> {
    use rayon::prelude::*;

    let paths = collect_workspace_file_paths(root, targets, exclude_globs)?;
    let loaded: Vec<(RepoPath, String)> = paths
        .into_par_iter()
        .filter_map(|(repo_path, abs_path)| {
            let raw = fs::read(&abs_path).ok()?;
            let normalized = normalize_newlines(&raw);
            let text = String::from_utf8(normalized).ok()?;
            Some((repo_path, text))
        })
        .collect();
    Ok(loaded.into_iter().collect())
}

#[derive(Clone, Debug)]
struct IgnoreRule {
    /// Directory prefix (relative to workspace root, `/` separated, empty at root) where this rule was defined.
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

fn load_ignore_files_in_dir(root: &Path, dir: &Path, rules: &mut Vec<IgnoreRule>) {
    let base_dir = dir
        .strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let base_dir = base_dir.trim_matches('/').to_string();

    for filename in [".gitignore", ".fouineignore"] {
        let Ok(content) = fs::read_to_string(dir.join(filename)) else {
            continue;
        };
        for raw_line in content.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (negated, rest) = if let Some(r) = trimmed.strip_prefix('!') {
                (true, r)
            } else {
                (false, trimmed)
            };
            let (anchored, rest) = if let Some(r) = rest.strip_prefix('/') {
                (true, r)
            } else {
                (false, rest)
            };
            let (dir_only, rest) = if let Some(r) = rest.strip_suffix('/') {
                (true, r)
            } else {
                (false, rest)
            };
            if rest.is_empty() {
                continue;
            }
            let anchored = anchored || rest.contains('/');
            rules.push(IgnoreRule {
                base_dir: base_dir.clone(),
                pattern: rest.to_string(),
                negated,
                dir_only,
                anchored,
            });
        }
    }
}

fn is_ignored_by_rules(rel_path: &str, is_dir: bool, rules: &[IgnoreRule]) -> bool {
    let mut ignored = false;
    for rule in rules {
        if rule.dir_only && !is_dir {
            continue;
        }
        let scoped = if rule.base_dir.is_empty() {
            rel_path
        } else if let Some(stripped) = rel_path
            .strip_prefix(&rule.base_dir)
            .and_then(|s| s.strip_prefix('/'))
        {
            stripped
        } else {
            continue;
        };

        let matched = if rule.anchored {
            glob_matches(&rule.pattern, scoped)
                || (rule.dir_only && scoped.starts_with(&format!("{}/", rule.pattern)))
        } else {
            let basename = scoped.rsplit('/').next().unwrap_or(scoped);
            glob_matches(&rule.pattern, basename) || glob_matches(&rule.pattern, scoped)
        };

        if matched {
            ignored = !rule.negated;
        }
    }
    ignored
}

fn collect_single_file_path(
    root: &Path,
    path: &Path,
    exclude_globs: &[String],
    ignore_rules: &[IgnoreRule],
    out: &mut Vec<(RepoPath, PathBuf)>,
) {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name == ".fouine.yaml" {
        return;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if exclude_globs.iter().any(|g| glob_matches(g, &rel_str))
        || is_ignored_by_rules(&rel_str, false, ignore_rules)
    {
        return;
    }
    let Ok(repo_path) = RepoPath::new(rel_str) else {
        return;
    };
    if is_supported_file(&repo_path) {
        if let Ok(meta) = fs::metadata(path)
            && meta.len() <= 2 * 1024 * 1024
        {
            out.push((repo_path, path.to_path_buf()));
        }
    }
}

fn walk_dir_paths(
    root: &Path,
    dir: &Path,
    exclude_globs: &[String],
    inherited_ignores: &[IgnoreRule],
    out: &mut Vec<(RepoPath, PathBuf)>,
) -> io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    let mut local_ignores;
    let active_ignores = if dir != root
        && (dir.join(".gitignore").is_file() || dir.join(".fouineignore").is_file())
    {
        local_ignores = inherited_ignores.to_vec();
        load_ignore_files_in_dir(root, dir, &mut local_ignores);
        &local_ignores[..]
    } else {
        inherited_ignores
    };

    for path in entries {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(
            name,
            ".git"
                | ".fouine"
                | ".claude"
                | ".worktrees"
                | ".direnv"
                | ".venv"
                | "__pycache__"
                | "target"
                | "node_modules"
                | ".terraform"
                | "vendor"
                | "dist"
                | "build"
        ) {
            continue;
        }
        if path.is_dir() {
            // Do not cross into nested git checkouts or worktrees embedded inside a workspace.
            if path.join(".git").exists() {
                continue;
            }
            let rel_str = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if exclude_globs.iter().any(|g| {
                glob_matches(g, &rel_str)
                    || g.strip_suffix("/**")
                        .is_some_and(|prefix| glob_matches(prefix, &rel_str))
            }) || is_ignored_by_rules(&rel_str, true, active_ignores)
            {
                continue;
            }
            walk_dir_paths(root, &path, exclude_globs, active_ignores, out)?;
        } else if path.is_file() {
            collect_single_file_path(root, &path, exclude_globs, active_ignores, out);
        }
    }
    Ok(())
}

pub fn is_supported_file(path: &RepoPath) -> bool {
    let fname = path.file_name();
    if fname == "Dockerfile"
        || fname.starts_with("Dockerfile.")
        || fname.ends_with(".Dockerfile")
        || fname == "Containerfile"
        || fname.starts_with("Containerfile.")
        || fname == "Chart.yaml"
        || fname == "Makefile"
        || fname == "Jenkinsfile"
        || fname == ".env"
        || fname.starts_with(".env.")
    {
        return true;
    }
    matches!(
        path.extension(),
        Some(
            "java"
                | "xml"
                | "go"
                | "rs"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "py"
                | "yaml"
                | "yml"
                | "tpl"
                | "tf"
                | "tfvars"
                | "json"
                | "toml"
                | "properties"
                | "ini"
                | "cfg"
                | "conf"
                | "sh"
                | "bash"
                | "ps1"
                | "rb"
                | "php"
                | "cs"
                | "sql"
        )
    )
}

fn frontend_for_path(path: &RepoPath) -> Option<Box<dyn LanguageFrontend>> {
    match path.extension()? {
        "java" | "xml" => Some(Box::new(JavaFrontend)),
        "go" => Some(Box::new(GoFrontend)),
        "rs" => Some(Box::new(RustFrontend)),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Box::new(TypeScriptFrontend)),
        "py" => Some(Box::new(PythonFrontend)),
        _ => None,
    }
}

/// Runs Stage 1 only for shard `shard_index / shard_total`, persisting `UnitFacts` into `cas`.
pub fn run_worker_stage1_shard(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
    shard_index: usize,
    shard_total: usize,
    cas: &LocalCas,
) -> (Vec<UnitFacts>, usize) {
    let subset: DetMap<RepoPath, String> = files
        .iter()
        .filter(|(p, _)| consistent_shard(p, shard_total) == shard_index)
        .map(|(p, s)| (p.clone(), s.clone()))
        .collect();

    let (units, recomputed, _cached) = extract_code_units(&subset, pack, config, Some(cas));
    (units, recomputed)
}

/// Executes the full unified two-stage Code + IaC pipeline (`ADR-001`–`ADR-010`) on an
/// in-memory normalized workspace map, optionally backed by a persistent `LocalCas`.
pub fn scan_workspace_in_memory(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
) -> ScanOutput {
    // Normalize CRLF -> LF defensively without re-cloning already-LF workspaces from disk.
    let owned_normalized: Option<DetMap<RepoPath, String>> =
        if files.values().any(|s| s.as_bytes().contains(&b'\r')) {
            Some(
                files
                    .iter()
                    .map(|(p, s)| {
                        let norm = if s.as_bytes().contains(&b'\r') {
                            String::from_utf8(normalize_newlines(s.as_bytes()))
                                .unwrap_or_else(|_| s.clone())
                        } else {
                            s.clone()
                        };
                        (p.clone(), norm)
                    })
                    .collect(),
            )
        } else {
            None
        };
    let normalized_files: &DetMap<RepoPath, String> = owned_normalized.as_ref().unwrap_or(files);

    let local_cas = config.cache_dir.as_ref().map(LocalCas::new);
    let (mut units, recomputed_units, cached_units) =
        extract_code_units(normalized_files, pack, config, local_cas.as_ref());

    let known_ids = pack.known_rule_ids();
    let mut iac_units = extract_or_load_iac_units(
        normalized_files,
        pack,
        config,
        &known_ids,
        local_cas.as_ref(),
    );
    let iac_units_count = iac_units.len();
    units.append(&mut iac_units);
    apply_cst_rules_to_units(
        &mut units,
        normalized_files,
        pack,
        config.debug_disable_prefilter,
        config.budget.jobs.max(1),
        local_cas.as_ref(),
    );
    units.sort_by(|a, b| a.path.cmp(&b.path));

    let scip_overrides = config
        .scip_index
        .as_deref()
        .map(load_scip_overrides)
        .unwrap_or_default();
    let graph =
        SymbolGraph::build_with_scip(&units, config.limits.max_dispatch_targets, scip_overrides);
    let prev_digests = local_cas
        .as_ref()
        .map(LocalCas::previous_summary_digests)
        .unwrap_or_default();

    let noop_cache = NoopSummaryCache;
    let summary_cache: &dyn SummaryCache = match &local_cas {
        Some(cas) => cas,
        None => &noop_cache,
    };

    let stage2_jobs = if config.force_spill {
        1
    } else {
        config.budget.jobs.max(1)
    };
    let solved = solve_taint_summaries_with_jobs(
        &graph,
        pack.taint_model_pack_digest,
        config.limits,
        summary_cache,
        if prev_digests.is_empty() {
            None
        } else {
            Some(&prev_digests)
        },
        stage2_jobs,
    );

    if let Some(ref cas) = local_cas {
        if solved.stats.recomputed_sccs > 0 || !cas.has_summary_pack() {
            let _ = cas.flush_summary_pack();
        }
        if recomputed_units > 0 || solved.stats.recomputed_sccs > 0 {
            let manifest = CacheManifest {
                schema_version: 1,
                commit_sha: config.base_commit_sha.clone(),
                engine_digest: engine_digest().to_hex(),
                rulepack_digest: pack.rpack_digest.to_hex(),
                units: DetMap::new(),
                summaries: DetMap::new(),
                unit_pack_refs: cas.read_unit_pack_refs(),
                summary_pack_ref: cas.read_summary_pack_ref(),
                signature: None,
            };
            let _ = cas.save_manifest("latest", &manifest);
        }
    }

    let ast_meta = pack.ast_rule_meta();
    let mut findings = stitch_findings(
        &units,
        normalized_files,
        &graph,
        &solved,
        &pack.taint_specs,
        &ast_meta,
    );
    for (p, src) in normalized_files {
        findings.extend(pack.scan_secrets_as_findings(p.as_str(), src));
    }
    apply_repo_ignores(
        &mut findings,
        &config.ignores,
        config.reference_date.as_deref(),
    );

    let mut notifications: Vec<ScanNotification> = config.extra_notifications.clone();
    for unit in &units {
        if let Some(reason) = unit.skipped {
            notifications.push(ScanNotification::FileSkipped {
                path: unit.path.clone(),
                reason,
                detail: format!("File `{}` skipped ({reason:?})", unit.path),
            });
        }
        for (desc_id, detail) in &unit.boundary_notices {
            notifications.push(ScanNotification::BoundaryUnresolved {
                descriptor_id: desc_id.clone(),
                path: unit.path.clone(),
                detail: detail.clone(),
            });
        }
    }
    for (path, reason, detail) in &solved.skipped_files {
        notifications.push(ScanNotification::FileSkipped {
            path: path.clone(),
            reason: *reason,
            detail: detail.clone(),
        });
    }
    notifications.sort();
    notifications.dedup();

    let coverage = HibouCoverage {
        mode: if cached_units > 0 || solved.stats.cache_hits > 0 {
            "incremental-equivalent".into()
        } else {
            "full".into()
        },
        effective_scope: "full".into(),
        base_commit_sha: config.base_commit_sha.clone(),
        base_manifest_digest: None,
        rulepack_digest: format!("blake3:{}", pack.rpack_digest.to_hex()),
        total_units: units.len(),
        recomputed_units,
        recomputed_sccs: solved.stats.recomputed_sccs,
        early_cutoff_hits: solved.stats.early_cutoff_hits,
        excluded_paths: config.exclude_paths.clone(),
    };

    let sarif = SarifLog::from_scan(&SarifBuildInput {
        engine_version: &config.engine_version,
        engine_digest: engine_digest(),
        rulepack_digest: pack.rpack_digest,
        rulepacks: &config.rulepacks,
        findings: &findings,
        notifications: &notifications,
        coverage,
        execution_successful: true,
    });

    let total_units = units.len();
    ScanOutput {
        sarif,
        findings,
        notifications,
        units,
        stats: solved.stats,
        total_units,
        recomputed_units,
        cached_units,
        iac_units: iac_units_count,
    }
}

/// Scans a directory on disk using `StatCache` + `WorkspaceSnapshot` fast path when caching is enabled.
pub fn scan_directory(
    root: &Path,
    pack: &CompiledRulePack,
    config: &ScanConfig,
) -> io::Result<ScanOutput> {
    scan_disk_with_fast_path(root, &[], pack, config)
}

/// Scans one or more target paths relative to `root` (`fouine scan -- <targets...>`).
pub fn scan_targets(
    root: &Path,
    targets: &[PathBuf],
    pack: &CompiledRulePack,
    config: &ScanConfig,
) -> io::Result<ScanOutput> {
    scan_disk_with_fast_path(root, targets, pack, config)
}

fn scan_disk_with_fast_path(
    root: &Path,
    targets: &[PathBuf],
    pack: &CompiledRulePack,
    config: &ScanConfig,
) -> io::Result<ScanOutput> {
    use rayon::prelude::*;

    let Some(cache_dir) = config.cache_dir.as_ref() else {
        let files = load_workspace_files_filtered(root, targets, &config.exclude_paths)?;
        return Ok(scan_workspace_in_memory(&files, pack, config));
    };

    let cas = LocalCas::new(cache_dir);
    let entries = collect_workspace_file_paths(root, targets, &config.exclude_paths)?;
    let mut stat_cache = cas.load_stat_cache();
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    // Parallel stat pass: unchanged files reuse their cached BLAKE3 hash without opening the file!
    struct FileCheck {
        repo_path: RepoPath,
        abs_path: PathBuf,
        stat_key: String,
        content_hash: [u8; 32],
        new_stat: Option<StatEntry>,
        loaded_text: Option<String>,
    }

    let checked: Vec<FileCheck> = entries
        .into_par_iter()
        .filter_map(|(repo_path, abs_path)| {
            let meta = fs::metadata(&abs_path).ok()?;
            let len = meta.len();
            let (mtime_secs, mtime_nanos) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos()))
                .unwrap_or((0, 0));
            let stat_key = format!("{}::{}", canonical_root.display(), repo_path.as_str());

            if let Some(prev) = stat_cache.get(&stat_key)
                && prev.mtime_secs == mtime_secs
                && prev.mtime_nanos == mtime_nanos
                && prev.len == len
            {
                return Some(FileCheck {
                    repo_path,
                    abs_path,
                    stat_key,
                    content_hash: prev.content_hash,
                    new_stat: None,
                    loaded_text: None,
                });
            }

            let raw = fs::read(&abs_path).ok()?;
            let normalized = normalize_newlines(&raw);
            let text = String::from_utf8(normalized).ok()?;
            let content_hash =
                *ContentDigest::hash("fouine.file.v1", &[text.as_bytes()]).as_bytes();
            let new_stat = Some(StatEntry {
                mtime_secs,
                mtime_nanos,
                len,
                content_hash,
            });
            Some(FileCheck {
                repo_path,
                abs_path,
                stat_key,
                content_hash,
                new_stat,
                loaded_text: Some(text),
            })
        })
        .collect();

    let mut stat_dirty = false;
    let mut tree_entries: Vec<(RepoPath, [u8; 32])> = Vec::with_capacity(checked.len());
    for item in &checked {
        tree_entries.push((item.repo_path.clone(), item.content_hash));
        if let Some(ref st) = item.new_stat {
            stat_cache.insert(item.stat_key.clone(), st.clone());
            stat_dirty = true;
        }
    }
    tree_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let snapshot_key = compute_workspace_snapshot_key(&tree_entries, pack, config);
    if let Some(raw) = cas.get_workspace_snapshot(snapshot_key)
        && let Ok(snap) = serde_json::from_slice::<CachedWorkspaceScan>(&raw)
    {
        if stat_dirty {
            let _ = cas.save_stat_cache(&stat_cache);
        }
        let coverage = HibouCoverage {
            mode: "incremental-equivalent".into(),
            effective_scope: "full".into(),
            base_commit_sha: config.base_commit_sha.clone(),
            base_manifest_digest: None,
            rulepack_digest: format!("blake3:{}", pack.rpack_digest.to_hex()),
            total_units: snap.total_units,
            recomputed_units: 0,
            recomputed_sccs: 0,
            early_cutoff_hits: snap.total_sccs,
            excluded_paths: config.exclude_paths.clone(),
        };
        let sarif = SarifLog::from_scan(&SarifBuildInput {
            engine_version: &config.engine_version,
            engine_digest: engine_digest(),
            rulepack_digest: pack.rpack_digest,
            rulepacks: &config.rulepacks,
            findings: &snap.findings,
            notifications: &snap.notifications,
            coverage,
            execution_successful: true,
        });
        return Ok(ScanOutput {
            sarif,
            findings: snap.findings,
            notifications: snap.notifications,
            units: Vec::new(),
            stats: SummarySolveStats {
                total_sccs: snap.total_sccs,
                recomputed_sccs: 0,
                cache_hits: snap.total_sccs,
                early_cutoff_hits: snap.total_sccs,
            },
            total_units: snap.total_units,
            recomputed_units: 0,
            cached_units: snap.code_units,
            iac_units: snap.iac_units,
        });
    }

    // Snapshot miss: read any remaining stat-hit files in parallel and run incremental Stage 1+2.
    let loaded_files: Vec<(RepoPath, String)> = checked
        .into_par_iter()
        .filter_map(|item| {
            if let Some(text) = item.loaded_text {
                return Some((item.repo_path, text));
            }
            let raw = fs::read(&item.abs_path).ok()?;
            let normalized = normalize_newlines(&raw);
            let text = String::from_utf8(normalized).ok()?;
            Some((item.repo_path, text))
        })
        .collect();
    let files: DetMap<RepoPath, String> = loaded_files.into_iter().collect();

    let out = scan_workspace_in_memory(&files, pack, config);
    let snap = CachedWorkspaceScan {
        findings: out.findings.clone(),
        notifications: out.notifications.clone(),
        total_units: out.total_units,
        code_units: out.recomputed_units + out.cached_units,
        iac_units: out.iac_units,
        total_sccs: out.stats.total_sccs,
    };
    if let Ok(bytes) = serde_json::to_vec(&snap) {
        let _ = cas.put_workspace_snapshot(snapshot_key, &bytes);
    }
    if stat_dirty {
        let _ = cas.save_stat_cache(&stat_cache);
    }
    Ok(out)
}

fn compute_workspace_snapshot_key(
    sorted_files: &[(RepoPath, [u8; 32])],
    pack: &CompiledRulePack,
    config: &ScanConfig,
) -> ContentDigest {
    let mut buf = Vec::with_capacity(sorted_files.len() * 64 + 512);
    buf.extend_from_slice(engine_digest().as_bytes());
    buf.extend_from_slice(pack.rpack_digest.as_bytes());
    buf.push(u8::from(config.debug_disable_prefilter));
    if let Ok(cfg_bytes) = serde_json::to_vec(&(
        &config.engine_version,
        &config.base_commit_sha,
        &config.exclude_paths,
        &config.ignores,
        &config.reference_date,
        &config.rulepacks,
        &config.extra_notifications,
    )) {
        buf.extend_from_slice(&cfg_bytes);
    }
    if let Some(ref scip_path) = config.scip_index
        && let Ok(scip_bytes) = fs::read(scip_path)
    {
        buf.extend_from_slice(ContentDigest::hash("fouine.scip.v1", &[&scip_bytes]).as_bytes());
    }
    for (path, hash) in sorted_files {
        buf.extend_from_slice(path.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(hash);
    }
    ContentDigest::hash("fouine.workspace.snapshot.v1", &[&buf])
}

fn extract_or_load_iac_units(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
    known_ids: &fouine_core::DetSet<String>,
    cas: Option<&LocalCas>,
) -> Vec<UnitFacts> {
    let iac_key = cas.map(|_| {
        let mut buf = Vec::new();
        buf.extend_from_slice(engine_digest().as_bytes());
        buf.extend_from_slice(pack.rpack_digest.as_bytes());
        for (path, src) in files {
            if frontend_for_path(path).is_none() {
                buf.extend_from_slice(path.as_str().as_bytes());
                buf.push(0);
                buf.extend_from_slice(
                    ContentDigest::hash("fouine.file.v1", &[src.as_bytes()]).as_bytes(),
                );
            }
        }
        ContentDigest::hash("fouine.iac.workspace.v1", &[&buf])
    });

    if let (Some(cas), Some(key)) = (cas, iac_key)
        && let Some(hit) = cas.get_iac_units(key)
    {
        return hit;
    }

    let mut iac_units = analyze_iac_workspace(files, config.limits, Some(known_ids));
    pack.evaluate_iac_graph_rules(&mut iac_units);
    if let (Some(cas), Some(key)) = (cas, iac_key) {
        let _ = cas.put_iac_units(key, &iac_units);
    }
    iac_units
}

fn extract_code_units(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
    cas: Option<&LocalCas>,
) -> (Vec<UnitFacts>, usize, usize) {
    let known_ids = pack.known_rule_ids();
    let mut cached_out = Vec::new();
    let mut work_items: Vec<WorkItem<(String, ContentDigest)>> = Vec::new();

    for (path, src) in files {
        let Some(frontend) = frontend_for_path(path) else {
            continue;
        };
        let content_key = UnitFacts::unit_cache_key(
            ENGINE_IR_VERSION,
            frontend.grammar_version(),
            pack.taint_model_pack_digest,
            src.as_bytes(),
        );
        // Scope CAS key with RepoPath so identical files at different paths or scan roots
        // never collide on embedded `UnitFacts.path` or path-derived `CallableId`s.
        let unit_key = ContentDigest::hash(
            "fouine.cas.unit.v1",
            &[content_key.as_bytes(), path.as_str().as_bytes()],
        );
        if let Some(cas) = cas
            && let Some(hit) = cas.get_unit_facts(unit_key)
        {
            cached_out.push(hit);
            continue;
        }
        let cost = (src.len() as u64).saturating_mul(frontend.cost_weight());
        work_items.push(WorkItem {
            path: path.clone(),
            estimated_cost: cost,
            payload: (src.clone(), unit_key),
        });
    }

    let cached_count = cached_out.len();
    let recomputed_count = work_items.len();

    let max_mem = config
        .budget
        .max_memory_bytes
        .unwrap_or(2 * 1024 * 1024 * 1024);
    let bp = Arc::new(if config.force_spill {
        BackpressureController::forced_spill(max_mem)
    } else {
        BackpressureController::new(max_mem)
    });

    let extracted = run_lpt_stage1(
        work_items,
        config.budget,
        &bp,
        |path, (src, key), _arena| {
            let frontend = frontend_for_path(path).expect("filtered frontend exists");
            let lang_models = pack.taint_models.for_language(frontend.language_id());
            let facts = frontend.extract_unit_facts(&ExtractionInput {
                path,
                normalized_source: src,
                limits: config.limits,
                known_rule_ids: Some(&known_ids),
                taint_models: lang_models,
            });
            (*key, facts)
        },
    );

    for (_path, (key, facts)) in extracted {
        if let Some(cas) = cas {
            let _ = cas.put_unit_facts(key, &facts);
        }
        cached_out.push(facts);
    }
    if let Some(cas) = cas
        && recomputed_count > 0
    {
        let _ = cas.flush_unit_pack();
    }

    cached_out.sort_by(|a, b| a.path.cmp(&b.path));
    (cached_out, recomputed_count, cached_count)
}

fn ts_language_for_path(path: &RepoPath) -> Option<(fouine_ir::LanguageId, tree_sitter::Language)> {
    match path.extension()? {
        "java" => Some((
            fouine_ir::LanguageId::Java,
            fouine_lang_java::tree_sitter_language(),
        )),
        "go" => Some((
            fouine_ir::LanguageId::Go,
            fouine_lang_go::tree_sitter_language(),
        )),
        "rs" => Some((
            fouine_ir::LanguageId::Rust,
            fouine_lang_rust::tree_sitter_language(),
        )),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some((
            fouine_ir::LanguageId::TypeScript,
            fouine_lang_ts::tree_sitter_language(path),
        )),
        "py" => Some((
            fouine_ir::LanguageId::Python,
            fouine_lang_python::tree_sitter_language(),
        )),
        _ => None,
    }
}

fn apply_cst_rules_to_units(
    units: &mut [UnitFacts],
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    disable_prefilter: bool,
    jobs: usize,
    cas: Option<&LocalCas>,
) {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    let has_cst_or_taint = pack
        .rules
        .iter()
        .any(|r| r.rule_clause.is_some() || r.dynamic_taint.is_some());
    if !has_cst_or_taint {
        return;
    }

    let messages: DetMap<String, String> = pack
        .rules
        .iter()
        .map(|r| (r.id.as_str().to_string(), r.message.clone()))
        .collect();
    let eng = engine_digest();
    let cst_dirty = AtomicBool::new(false);

    let run_one = |unit: &mut UnitFacts| {
        if unit.skipped.is_some() {
            return;
        }
        let Some((lang, ts_lang)) = ts_language_for_path(&unit.path) else {
            return;
        };
        let Some(src) = files.get(&unit.path) else {
            return;
        };
        let cst_key = cas.map(|_| {
            ContentDigest::hash(
                "fouine.cst.unit.v1",
                &[
                    eng.as_bytes(),
                    pack.rpack_digest.as_bytes(),
                    &[u8::from(disable_prefilter)],
                    unit.path.as_str().as_bytes(),
                    ContentDigest::hash("fouine.file.v1", &[src.as_bytes()]).as_bytes(),
                ],
            )
        });
        if let (Some(cas), Some(key)) = (cas, cst_key)
            && let Some(cached_cands) = cas.get_cst_findings(key)
        {
            if !cached_cands.is_empty() {
                unit.ast_findings.extend(cached_cands);
                unit.ast_findings.sort();
                unit.ast_findings.dedup();
            }
            return;
        }

        let mut cands: Vec<AstFindingCandidate> = Vec::new();
        if pack.needs_cst_parse(lang, src, disable_prefilter) {
            let mut parser = tree_sitter::Parser::new();
            if parser.set_language(&ts_lang).is_ok()
                && let Some(tree) = parser.parse(src, None)
            {
                let mut all_matches = pack.match_cst_rules(&tree, lang, src, disable_prefilter);
                all_matches.extend(pack.match_dynamic_taint_rules(&tree, lang, src));
                for m in all_matches {
                    let msg = messages
                        .get(m.rule_id.as_str())
                        .cloned()
                        .unwrap_or_else(|| format!("Pattern match for {}", m.rule_id));
                    cands.push(AstFindingCandidate {
                        rule_id: m.rule_id.as_str().to_string(),
                        message: msg,
                        callable_qname: format!("<cst:{}>", unit.path),
                        span: m.span,
                        normalized_match: m.normalized_match,
                        origin: None,
                    });
                }
            }
        }

        if let (Some(cas), Some(key)) = (cas, cst_key) {
            cas.put_cst_findings(key, cands.clone());
            cst_dirty.store(true, Ordering::Relaxed);
        }
        if !cands.is_empty() {
            unit.ast_findings.extend(cands);
            unit.ast_findings.sort();
            unit.ast_findings.dedup();
        }
    };

    if jobs <= 1 || units.len() < 16 {
        units.iter_mut().for_each(run_one);
    } else if let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(jobs).build() {
        pool.install(|| {
            units.par_iter_mut().for_each(run_one);
        });
    } else {
        units.par_iter_mut().for_each(run_one);
    }

    if let Some(cas) = cas
        && cst_dirty.load(Ordering::Relaxed)
    {
        let _ = cas.flush_cst_pack();
    }
}

/// Loads optional SCIP exact symbol overrides (`--scip index.scip.json`, `ADR-004 §2.2`).
pub fn load_scip_overrides(path: &Path) -> DetMap<(RepoPath, u32), fouine_core::CallableId> {
    let mut out = DetMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return out;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        return out;
    };
    if let Some(entries) = val.get("overrides").and_then(|v| v.as_array()) {
        for item in entries {
            if let (Some(src_path), Some(byte_off), Some(target_path), Some(qname), Some(arity)) = (
                item.get("path").and_then(|v| v.as_str()),
                item.get("byte_offset").and_then(|v| v.as_u64()),
                item.get("target_path").and_then(|v| v.as_str()),
                item.get("target_qname").and_then(|v| v.as_str()),
                item.get("target_arity").and_then(|v| v.as_u64()),
            ) && let (Ok(sp), Ok(tp)) = (RepoPath::new(src_path), RepoPath::new(target_path))
            {
                let cid = fouine_core::CallableId::new(&tp, qname, arity as u16);
                out.insert((sp, byte_off as u32), cid);
            }
        }
    }
    out
}

pub fn engine_digest() -> ContentDigest {
    ContentDigest::hash(
        "fouine.engine.v1",
        &[
            ENGINE_IR_VERSION.as_bytes(),
            env!("CARGO_PKG_VERSION").as_bytes(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polyglot_symbol_graph_never_cross_taints_java_into_go() {
        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("src/App.java").unwrap(),
            r#"
class App {
    void handle(javax.servlet.http.HttpServletRequest req) {
        String p = req.getParameter("f");
        load(p);
    }
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("pkg/cfg.go").unwrap(),
            r#"
package pkg
import "os"
func load(path string) ([]byte, error) {
    return os.ReadFile(path)
}
"#
            .into(),
        );

        let pack = CompiledRulePack::embedded_default();
        let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
        assert!(
            !out.findings
                .iter()
                .any(|f| f.rule_id.as_str().starts_with("FJ") && f.path.as_str().ends_with(".go")),
            "Java rule must never fire on Go file: {:?}",
            out.findings
        );
    }

    #[test]
    fn embedded_cst_rules_emit_human_slug_names() {
        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("tls.go").unwrap(),
            "package p\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n"
                .into(),
        );
        files.insert(
            RepoPath::new("bad.ts").unwrap(),
            "export function f(x: string) { return eval(x); }\n".into(),
        );
        let pack = CompiledRulePack::embedded_default();
        let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
        let fg295 = out
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == "FG295")
            .expect("FG295 finding");
        assert_eq!(fg295.rule_name, "go-tls-skip-verify");
        let ft095 = out
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == "FT095")
            .expect("FT095 finding");
        assert_eq!(ft095.rule_name, "ts-dynamic-eval");
    }

    #[test]
    fn walk_dir_honors_gitignore_and_skips_claude_worktrees() {
        let dir = std::env::temp_dir().join(format!("fouine-ignore-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("ignored_dir")).unwrap();
        fs::create_dir_all(dir.join(".claude/worktrees/wt1")).unwrap();
        fs::create_dir_all(dir.join("nested_repo/.git")).unwrap();

        fs::write(
            dir.join(".gitignore"),
            "ignored_dir/\n*.gen.go\n!keep.gen.go\n",
        )
        .unwrap();
        fs::write(dir.join("src/ok.go"), "package main\n").unwrap();
        fs::write(dir.join("src/skip.gen.go"), "package main\n").unwrap();
        fs::write(dir.join("src/keep.gen.go"), "package main\n").unwrap();
        fs::write(dir.join("ignored_dir/bad.go"), "package main\n").unwrap();
        fs::write(dir.join(".claude/worktrees/wt1/dup.go"), "package main\n").unwrap();
        fs::write(dir.join("nested_repo/main.go"), "package main\n").unwrap();

        let files = load_workspace_files(&dir).unwrap();
        let paths: Vec<&str> = files.keys().map(RepoPath::as_str).collect();
        assert!(paths.contains(&"src/ok.go"), "paths: {paths:?}");
        assert!(paths.contains(&"src/keep.gen.go"), "paths: {paths:?}");
        assert!(!paths.contains(&"src/skip.gen.go"), "paths: {paths:?}");
        assert!(!paths.contains(&"ignored_dir/bad.go"), "paths: {paths:?}");
        assert!(
            !paths.contains(&".claude/worktrees/wt1/dup.go"),
            "paths: {paths:?}"
        );
        assert!(
            !paths.contains(&"nested_repo/main.go"),
            "paths: {paths:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_cache_workspace_snapshot_and_incremental_invalidation_preserve_exact_findings() {
        let dir =
            std::env::temp_dir().join(format!("fouine-phase3-snap-test-{}", std::process::id()));
        let cas_dir = dir.join(".cas");
        let repo_dir = dir.join("repo");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&repo_dir).unwrap();

        fs::write(
            repo_dir.join("tls.go"),
            "package p\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n",
        )
        .unwrap();
        fs::write(repo_dir.join("Dockerfile"), "FROM alpine:latest\n").unwrap();

        let pack = CompiledRulePack::embedded_default();
        let cfg = ScanConfig {
            cache_dir: Some(cas_dir.clone()),
            ..ScanConfig::default()
        };

        // 1. Cold scan populates UnitPack, IaC cache, CST cache, StatCache, and WorkspaceSnapshot.
        let cold = scan_directory(&repo_dir, &pack, &cfg).unwrap();
        assert_eq!(cold.recomputed_units, 1);
        assert_eq!(cold.cached_units, 0);
        assert_eq!(cold.iac_units, 1);
        assert!(cold.findings.iter().any(|f| f.rule_id.as_str() == "FG295"));
        assert!(cold.findings.iter().any(|f| f.rule_id.as_str() == "FD002"));

        // 2. Warm scan with 0 edits hits StatCache + WorkspaceSnapshot with bit-identical findings.
        let warm = scan_directory(&repo_dir, &pack, &cfg).unwrap();
        assert_eq!(warm.recomputed_units, 0);
        assert_eq!(warm.cached_units, 1);
        assert_eq!(warm.iac_units, 1);
        assert_eq!(warm.total_units, cold.total_units);
        assert_eq!(warm.findings, cold.findings);
        assert_eq!(warm.sarif.runs[0].results, cold.sarif.runs[0].results);

        // 3. Editing tls.go invalidates the snapshot cleanly while keeping IaC findings intact.
        fs::write(
            repo_dir.join("tls.go"),
            "package p\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: false}\n",
        )
        .unwrap();
        let after_fix = scan_directory(&repo_dir, &pack, &cfg).unwrap();
        assert_eq!(after_fix.recomputed_units, 1);
        assert!(
            !after_fix
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "FG295")
        );
        assert!(
            after_fix
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "FD002")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
