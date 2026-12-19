#![forbid(unsafe_code)]

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};

use fouine_cache::{CacheManifest, LocalCas, StatEntry};
use fouine_core::{
    ContentDigest, DetMap, DiagnosticCode, FuelLimits, RepoPath, normalize_newlines,
};
use fouine_ir::{AstFindingCandidate, ExtractionInput, LanguageFrontend, UnitFacts};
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
use fouine_rules::{CompiledRulePack, IgnoreEntry, apply_repo_ignores_audited, glob_matches};
pub use fouine_sarif::ScanNotification;
use fouine_sarif::{HibouCoverage, RulepackProvenance, SarifBuildInput, SarifLog};
use fouine_scheduler::{BackpressureController, ResourceBudget, WorkItem, run_lpt_stage1};
use fouine_taint::{
    Finding, NoopSummaryCache, SummaryCache, SummarySolveStats, SymbolGraph,
    solve_taint_summaries_with_jobs, stitch_findings,
};
use serde::{Deserialize, Serialize};

pub const ENGINE_IR_VERSION: &str = "fouine.ir.v28";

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
    pub partial_scope: bool,
    pub target_paths: Vec<String>,
    pub extra_notifications: Vec<ScanNotification>,
    pub max_cache_bytes: Option<u64>,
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
            engine_version: fouine_core::ENGINE_VERSION.to_string(),
            base_commit_sha: None,
            exclude_paths: Vec::new(),
            ignores: Vec::new(),
            reference_date: None,
            rulepacks: Vec::new(),
            partial_scope: false,
            target_paths: Vec::new(),
            extra_notifications: Vec::new(),
            max_cache_bytes: None,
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
    pub iac_invocation_digest: Option<ContentDigest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedWorkspaceScan {
    findings: Vec<Finding>,
    notifications: Vec<ScanNotification>,
    total_units: usize,
    code_units: usize,
    iac_units: usize,
    total_sccs: usize,
    #[serde(default)]
    iac_invocation_digest: Option<ContentDigest>,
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

#[derive(Default)]
struct IgnoreDiscovery {
    rules: Vec<IgnoreRule>,
    excluded_paths: Vec<String>,
    digest_parts: Vec<(String, ContentDigest)>,
    notifications: Vec<ScanNotification>,
}

impl IgnoreDiscovery {
    // Record actual omissions, including .gitignore, without exporting unused
    // patterns or treating negated rules as exclusions. Bound SARIF growth.
    fn record_exclusion(&mut self, path: String) {
        const MAX_EXCLUSIONS: usize = 1024;
        if self.excluded_paths.len() < MAX_EXCLUSIONS {
            self.excluded_paths.push(path);
        } else if self.excluded_paths.len() == MAX_EXCLUSIONS {
            self.excluded_paths.push("**".into());
            self.notifications
                .push(ScanNotification::BoundaryUnresolved {
                    descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                    path: workspace_boundary_path(),
                    detail: "Too many excluded paths to prove coverage".into(),
                });
        }
    }

    fn combined_digest(&self) -> ContentDigest {
        let mut sorted = self.digest_parts.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let mut buf = Vec::new();
        for (path, digest) in sorted {
            buf.extend_from_slice(path.as_bytes());
            buf.push(0);
            buf.extend_from_slice(digest.as_bytes());
        }
        ContentDigest::hash("fouine.ignore-files.v1", &[&buf])
    }
}

/// Collects eligible `(RepoPath, PathBuf)` entries under `root` respecting `.gitignore` / `.fouineignore`
/// and `exclude_globs`, without reading source file contents (`3.1` `StatCache` fast path).
fn collect_workspace_file_paths(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
    max_ignore_file_bytes: usize,
) -> io::Result<(Vec<(RepoPath, PathBuf)>, IgnoreDiscovery)> {
    let mut out = Vec::new();
    let mut discovery = IgnoreDiscovery::default();
    load_ignore_files_in_dir(root, root, max_ignore_file_bytes, &mut discovery);
    if targets.is_empty() {
        let root_rules = discovery.rules.clone();
        walk_dir_paths(
            root,
            root,
            exclude_globs,
            &root_rules,
            max_ignore_file_bytes,
            &mut discovery,
            &mut out,
        )?;
        discovery.excluded_paths.sort();
        discovery.excluded_paths.dedup();
        return Ok((out, discovery));
    }

    let canonical_root = root.canonicalize()?;
    let root_rules = discovery.rules.clone();
    for target in targets {
        let abs = if target.is_absolute() {
            target.clone()
        } else {
            root.join(target)
        };
        let abs = abs.canonicalize()?;
        if !abs.starts_with(&canonical_root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target outside workspace",
            ));
        }
        let before = out.len();
        if abs.is_dir() {
            walk_dir_paths(
                &canonical_root,
                &abs,
                exclude_globs,
                &root_rules,
                max_ignore_file_bytes,
                &mut discovery,
                &mut out,
            )?;
        } else if abs.is_file() {
            collect_single_file_path(
                &canonical_root,
                &abs,
                exclude_globs,
                &root_rules,
                &mut discovery,
                &mut out,
            );
            if before == out.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target excluded or unsupported",
                ));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected file or directory",
            ));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    discovery.excluded_paths.sort();
    discovery.excluded_paths.dedup();
    Ok((out, discovery))
}

/// Loads eligible files under `root` restricted to optional `targets` and excluding `exclude_globs`
/// (`ADR-014 §4.5` multi-target `-- <targets...>` + repeatable `--exclude=<glob>`).
pub fn load_workspace_files_filtered(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
) -> io::Result<DetMap<RepoPath, String>> {
    let inputs = load_workspace_inputs(
        root,
        targets,
        exclude_globs,
        FuelLimits::default().max_file_bytes,
    )?;
    if let Some((path, why)) = inputs.skipped.first() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {why:?}", path.as_str()),
        ));
    }
    Ok(inputs.files)
}

#[derive(Default)]
pub struct WorkspaceInputs {
    pub files: DetMap<RepoPath, String>,
    pub skipped: Vec<(RepoPath, fouine_core::SkipReason)>,
    pub fouineignore_excluded: Vec<String>,
    pub notifications: Vec<ScanNotification>,
    pub truncated: bool,
}

const MAX_TRUNCATION_FILE_NOTIFICATIONS: usize = 64;

fn effective_workspace_byte_limit(limits: FuelLimits, max_memory_bytes: Option<u64>) -> usize {
    let mem_cap = max_memory_bytes
        .map(|m| usize::try_from(m / 2).unwrap_or(usize::MAX))
        .unwrap_or(limits.max_workspace_bytes);
    limits.max_workspace_bytes.min(mem_cap)
}

fn workspace_boundary_path() -> RepoPath {
    RepoPath::new("<workspace>").expect("valid sentinel path")
}

pub fn load_workspace_inputs(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
    max: usize,
) -> io::Result<WorkspaceInputs> {
    let limits = FuelLimits {
        max_file_bytes: max,
        ..FuelLimits::default()
    };
    load_workspace_inputs_with_limits(root, targets, exclude_globs, limits)
}

pub fn load_workspace_inputs_with_limits(
    root: &Path,
    targets: &[PathBuf],
    exclude_globs: &[String],
    limits: FuelLimits,
) -> io::Result<WorkspaceInputs> {
    let (mut paths, discovery) =
        collect_workspace_file_paths(root, targets, exclude_globs, limits.max_ignore_file_bytes)?;
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    let mut notifications = discovery.notifications;
    let mut truncated = false;
    let mut extra_skipped = Vec::new();
    if paths.len() > limits.max_workspace_files {
        truncated = true;
        let overflow = paths.split_off(limits.max_workspace_files);
        let overflow_count = overflow.len();
        for (p, _) in overflow.into_iter().take(MAX_TRUNCATION_FILE_NOTIFICATIONS) {
            extra_skipped.push((p, fouine_core::SkipReason::ResourceLimit));
        }
        notifications.push(ScanNotification::BoundaryUnresolved {
            descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
            path: workspace_boundary_path(),
            detail: format!(
                "Workspace file limit exceeded ({}): {overflow_count} files omitted",
                limits.max_workspace_files
            ),
        });
    }
    let mut inputs = read_inputs_bounded(paths, limits.max_file_bytes, limits.max_workspace_bytes);
    if inputs.truncated {
        truncated = true;
    }
    inputs.skipped.extend(extra_skipped);
    inputs.fouineignore_excluded = discovery.excluded_paths;
    notifications.extend(inputs.notifications);
    inputs.notifications = notifications;
    inputs.truncated = truncated;
    Ok(inputs)
}

fn read_inputs_bounded(
    paths: Vec<(RepoPath, PathBuf)>,
    max_file_bytes: usize,
    max_workspace_bytes: usize,
) -> WorkspaceInputs {
    use rayon::prelude::*;
    let mut inputs = WorkspaceInputs::default();
    let admitted = admit_inputs(paths, max_file_bytes, max_workspace_bytes, &mut inputs);
    let had_boundary = !inputs.notifications.is_empty();
    let results: Vec<_> = admitted
        .into_par_iter()
        .map(|(path, abs, _meta)| (path, read_input(&abs, max_file_bytes)))
        .collect();
    let mut actual_bytes = 0usize;
    let mut extra_omitted = 0usize;
    let mut extra_omitted_bytes = 0usize;
    for (path, result) in results {
        match result {
            Ok(text) => {
                if actual_bytes.saturating_add(text.len()) > max_workspace_bytes {
                    inputs.truncated = true;
                    extra_omitted += 1;
                    extra_omitted_bytes = extra_omitted_bytes.saturating_add(text.len());
                    if extra_omitted <= MAX_TRUNCATION_FILE_NOTIFICATIONS {
                        inputs
                            .skipped
                            .push((path, fouine_core::SkipReason::ResourceLimit));
                    }
                    continue;
                }
                actual_bytes = actual_bytes.saturating_add(text.len());
                inputs.files.insert(path, text);
            }
            Err(why) => inputs.skipped.push((path, why)),
        }
    }
    if extra_omitted > 0 && !had_boundary {
        inputs.notifications.push(ScanNotification::BoundaryUnresolved {
            descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
            path: workspace_boundary_path(),
            detail: format!(
                "Aggregate workspace byte budget exceeded ({max_workspace_bytes} bytes): {extra_omitted} files ({extra_omitted_bytes} bytes) omitted after concurrent growth"
            ),
        });
    }
    inputs
}

// Reserve raw bytes in path order before parallel reads. Cache hits, misses and
// uncached scans must choose the same files, including CRLF and invalid UTF-8.
fn admit_inputs(
    paths: Vec<(RepoPath, PathBuf)>,
    max_file_bytes: usize,
    max_workspace_bytes: usize,
    inputs: &mut WorkspaceInputs,
) -> Vec<(RepoPath, PathBuf, fs::Metadata)> {
    use rayon::prelude::*;
    let stats: Vec<_> = paths
        .into_par_iter()
        .map(|(p, abs)| {
            let meta = fs::symlink_metadata(&abs);
            (p, abs, meta)
        })
        .collect();
    let mut within_budget = Vec::new();
    let mut pre_bytes = 0usize;
    let mut omitted_files = 0usize;
    let mut omitted_bytes = 0usize;

    for (path, abs, stat) in stats {
        let Some(meta) = stat.ok().filter(fs::Metadata::is_file) else {
            inputs
                .skipped
                .push((path, fouine_core::SkipReason::ResourceLimit));
            continue;
        };
        let len = meta.len();
        if len > max_file_bytes as u64 {
            inputs
                .skipped
                .push((path, fouine_core::SkipReason::TooLarge));
            continue;
        }
        let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
        if pre_bytes.saturating_add(len_usize) > max_workspace_bytes {
            inputs.truncated = true;
            omitted_files += 1;
            omitted_bytes = omitted_bytes.saturating_add(len_usize);
            if omitted_files <= MAX_TRUNCATION_FILE_NOTIFICATIONS {
                inputs
                    .skipped
                    .push((path, fouine_core::SkipReason::ResourceLimit));
            }
            continue;
        }
        pre_bytes = pre_bytes.saturating_add(len_usize);
        within_budget.push((path, abs, meta));
    }

    if omitted_files > 0 {
        inputs.notifications.push(ScanNotification::BoundaryUnresolved {
            descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
            path: workspace_boundary_path(),
            detail: format!(
                "Aggregate workspace byte budget exceeded ({max_workspace_bytes} bytes): {omitted_files} files ({omitted_bytes} bytes) omitted"
            ),
        });
    }
    within_budget
}

type FdStat = (u64, u32, u64);

// Check the bytes actually read, even when a file grows after discovery.
fn read_input_with_meta(
    path: &Path,
    max: usize,
) -> Result<(String, Option<FdStat>), fouine_core::SkipReason> {
    use fouine_core::SkipReason;
    use std::io::Read;
    let file = fs::File::open(path).map_err(|_| SkipReason::ResourceLimit)?;
    let pre_stat = file.metadata().ok().map(|meta| {
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        (mtime_secs, mtime_nanos, meta.len())
    });
    let mut bytes = Vec::new();
    file.take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| SkipReason::ResourceLimit)?;
    if bytes.len() > max {
        return Err(SkipReason::TooLarge);
    }
    let fd_stat = pre_stat.filter(|(_, _, len)| *len == bytes.len() as u64);
    let bytes = if bytes.contains(&b'\r') {
        normalize_newlines(&bytes)
    } else {
        bytes
    };
    let text = String::from_utf8(bytes).map_err(|_| SkipReason::ParseError)?;
    Ok((text, fd_stat))
}

pub fn read_input(path: &Path, max: usize) -> Result<String, fouine_core::SkipReason> {
    read_input_with_meta(path, max).map(|(text, _)| text)
}

fn skipped_input(path: RepoPath, reason: fouine_core::SkipReason) -> ScanNotification {
    use fouine_core::SkipReason;
    ScanNotification::FileSkipped {
        path,
        reason,
        detail: match reason {
            SkipReason::TooLarge => "input exceeds file size limit",
            SkipReason::ParseError => "input is not valid UTF-8",
            SkipReason::Timeout => "input analysis timed out",
            SkipReason::ResourceLimit => "could not read input or resource budget exceeded",
        }
        .into(),
    }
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

fn load_ignore_files_in_dir(
    root: &Path,
    dir: &Path,
    max_ignore_file_bytes: usize,
    discovery: &mut IgnoreDiscovery,
) -> usize {
    let base_dir = dir
        .strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let base_dir = base_dir.trim_matches('/').to_string();
    let mut added = 0usize;

    for filename in [".gitignore", ".fouineignore"] {
        let ignore = dir.join(filename);
        if ignore.is_symlink() || !ignore.exists() {
            continue;
        }
        let rel_ignore = if base_dir.is_empty() {
            filename.to_string()
        } else {
            format!("{base_dir}/{filename}")
        };
        let content = match read_input(&ignore, max_ignore_file_bytes) {
            Ok(text) => text,
            Err(why) => {
                if let Ok(rp) = RepoPath::new(&rel_ignore) {
                    discovery
                        .notifications
                        .push(ScanNotification::BoundaryUnresolved {
                            descriptor_id: DiagnosticCode::IgnoreFileLimit.as_str().into(),
                            path: rp,
                            detail: format!(
                                "Ignore file `{rel_ignore}` could not be read within {max_ignore_file_bytes}-byte limit ({why:?})"
                            ),
                        });
                }
                discovery.digest_parts.push((
                    rel_ignore.clone(),
                    ContentDigest::hash("fouine.ignore-err.v1", &[format!("{why:?}").as_bytes()]),
                ));
                continue;
            }
        };
        discovery.digest_parts.push((
            rel_ignore,
            ContentDigest::hash("fouine.file.v1", &[content.as_bytes()]),
        ));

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
            discovery.rules.push(IgnoreRule {
                base_dir: base_dir.clone(),
                pattern: rest.to_string(),
                negated,
                dir_only,
                anchored,
            });
            added += 1;
        }
    }
    added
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
    discovery: &mut IgnoreDiscovery,
    out: &mut Vec<(RepoPath, PathBuf)>,
) {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name == ".fouine.yaml" {
        return;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let Ok(repo_path) = RepoPath::new(rel_str) else {
        return;
    };
    let supported = is_supported_file(&repo_path);
    let excluded = exclude_globs
        .iter()
        .any(|g| glob_matches(g, repo_path.as_str()))
        || is_ignored_by_rules(repo_path.as_str(), false, ignore_rules);
    if supported {
        if excluded {
            discovery.record_exclusion(repo_path.as_str().to_string());
            return;
        }
        out.push((repo_path, path.to_path_buf()));
    } else if !excluded && has_supported_shebang(path, &repo_path) {
        out.push((repo_path, path.to_path_buf()));
    }
}

fn has_supported_shebang(abs_path: &Path, repo_path: &RepoPath) -> bool {
    use std::io::Read;
    if repo_path.extension().is_some()
        || repo_path.file_name().starts_with('.')
        || is_supported_file(repo_path)
    {
        return false;
    }
    // Never open symlinks, FIFOs, sockets, or device nodes during discovery.
    if !fs::symlink_metadata(abs_path).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let Ok(file) = fs::File::open(abs_path) else {
        return false;
    };
    let mut buf = [0u8; 128];
    let n = file.take(128).read(&mut buf).unwrap_or(0);
    if n < 3 || !buf[..n].starts_with(b"#!") {
        return false;
    }
    let line_end = buf[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    let Ok(head) = std::str::from_utf8(&buf[..line_end]) else {
        return false;
    };
    matches!(
        fouine_ir::script::classify_shebang(head).map(|(t, _)| t),
        Some(
            fouine_ir::EmbeddedScriptTarget::Shell { .. }
                | fouine_ir::EmbeddedScriptTarget::Language(_)
        )
    )
}

fn is_builtin_ignored_dir(name: &str) -> bool {
    matches!(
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
    )
}

fn dir_excluded(dir_rel: &str, exclude_globs: &[String], rules: &[IgnoreRule]) -> bool {
    exclude_globs.iter().any(|g| {
        glob_matches(g, dir_rel)
            || g.strip_suffix("/**")
                .is_some_and(|prefix| glob_matches(prefix, dir_rel))
    }) || is_ignored_by_rules(dir_rel, true, rules)
}

/// Reports whether a workspace-relative `RepoPath` under `root` is eligible for analysis,
/// matching the exact built-in directory skips, nested-`.git` isolation, `.gitignore`/`.fouineignore`,
/// and `--exclude` globs enforced by [`load_workspace_files_filtered`].
pub fn is_workspace_file_eligible(root: &Path, path: &RepoPath, exclude_globs: &[String]) -> bool {
    let fname = path.file_name();
    if fname == ".fouine.yaml" {
        return false;
    }
    let supported_by_name = is_supported_file(path);
    if !supported_by_name && (path.extension().is_some() || fname.starts_with('.')) {
        return false;
    }

    let mut discovery = IgnoreDiscovery::default();
    load_ignore_files_in_dir(
        root,
        root,
        FuelLimits::default().max_ignore_file_bytes,
        &mut discovery,
    );

    let rel_str = path.as_str();
    let mut parts = rel_str.split('/').peekable();
    let mut ancestor_rel = String::new();
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if is_builtin_ignored_dir(seg) {
            return false;
        }
        if !ancestor_rel.is_empty() {
            ancestor_rel.push('/');
        }
        ancestor_rel.push_str(seg);
        let ancestor_abs = root.join(&ancestor_rel);
        if ancestor_abs.is_symlink()
            || ancestor_abs.join(".git").exists()
            || dir_excluded(&ancestor_rel, exclude_globs, &discovery.rules)
        {
            return false;
        }
        if ancestor_abs.join(".gitignore").is_file() || ancestor_abs.join(".fouineignore").is_file()
        {
            load_ignore_files_in_dir(
                root,
                &ancestor_abs,
                FuelLimits::default().max_ignore_file_bytes,
                &mut discovery,
            );
        }
    }

    let target_abs = root.join(rel_str);
    if target_abs.is_symlink()
        || exclude_globs.iter().any(|g| glob_matches(g, rel_str))
        || is_ignored_by_rules(rel_str, false, &discovery.rules)
    {
        return false;
    }
    supported_by_name || has_supported_shebang(&target_abs, path)
}

fn walk_dir_paths(
    root: &Path,
    dir: &Path,
    exclude_globs: &[String],
    inherited_ignores: &[IgnoreRule],
    max_ignore_file_bytes: usize,
    discovery: &mut IgnoreDiscovery,
    out: &mut Vec<(RepoPath, PathBuf)>,
) -> io::Result<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_file() || kind.is_dir() {
            entries.push((entry.path(), kind.is_dir()));
        }
    }
    entries.sort();

    let mut local_ignores;
    let active_ignores = if dir != root
        && (dir.join(".gitignore").is_file() || dir.join(".fouineignore").is_file())
    {
        let start = discovery.rules.len();
        load_ignore_files_in_dir(root, dir, max_ignore_file_bytes, discovery);
        local_ignores = inherited_ignores.to_vec();
        local_ignores.extend_from_slice(&discovery.rules[start..]);
        &local_ignores[..]
    } else {
        inherited_ignores
    };

    for (path, is_dir) in entries {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if is_builtin_ignored_dir(name) {
            continue;
        }
        if is_dir {
            // Do not cross into nested git checkouts or worktrees embedded inside a workspace.
            if path.join(".git").exists() {
                continue;
            }
            let rel_str = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if dir_excluded(&rel_str, exclude_globs, active_ignores) {
                discovery.record_exclusion(format!("{rel_str}/**"));
                continue;
            }
            walk_dir_paths(
                root,
                &path,
                exclude_globs,
                active_ignores,
                max_ignore_file_bytes,
                discovery,
                out,
            )?;
        } else {
            collect_single_file_path(root, &path, exclude_globs, active_ignores, discovery, out);
        }
    }
    Ok(())
}

pub fn is_supported_file(path: &RepoPath) -> bool {
    if fouine_iac::is_iac_input_path(path) {
        return true;
    }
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
                | "zsh"
                | "ksh"
                | "dash"
                | "ash"
                | "ps1"
                | "rb"
                | "php"
                | "phtml"
                | "cs"
                | "kt"
                | "kts"
                | "c"
                | "cc"
                | "cpp"
                | "cxx"
                | "h"
                | "hpp"
                | "hh"
                | "hxx"
                | "sql"
        )
    )
}

fn frontend_for_language(lang: fouine_ir::LanguageId) -> Option<Box<dyn LanguageFrontend>> {
    match lang {
        fouine_ir::LanguageId::Java => Some(Box::new(JavaFrontend)),
        fouine_ir::LanguageId::Go => Some(Box::new(GoFrontend)),
        fouine_ir::LanguageId::Rust => Some(Box::new(RustFrontend)),
        fouine_ir::LanguageId::TypeScript => Some(Box::new(TypeScriptFrontend)),
        fouine_ir::LanguageId::Python => Some(Box::new(PythonFrontend)),
        fouine_ir::LanguageId::CSharp => Some(Box::new(CSharpFrontend)),
        fouine_ir::LanguageId::Kotlin => Some(Box::new(KotlinFrontend)),
        fouine_ir::LanguageId::Php => Some(Box::new(PhpFrontend)),
        fouine_ir::LanguageId::C => Some(Box::new(CFrontend)),
        fouine_ir::LanguageId::Cpp => Some(Box::new(CppFrontend)),
        fouine_ir::LanguageId::Ruby => Some(Box::new(RubyFrontend)),
        fouine_ir::LanguageId::Shell => Some(Box::new(ShellFrontend)),
        _ => None,
    }
}

fn frontend_for_path(path: &RepoPath) -> Option<Box<dyn LanguageFrontend>> {
    frontend_for_path_and_source(path, None)
}

fn frontend_for_path_and_source(
    path: &RepoPath,
    src_head: Option<&str>,
) -> Option<Box<dyn LanguageFrontend>> {
    if let Some(target) = fouine_ir::script::resolve_standalone_script(path, src_head) {
        return target.language_id().and_then(frontend_for_language);
    }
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

    let (units, recomputed, _cached) = extract_code_units(&subset, pack, config, false, Some(cas));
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

    // Enforce aggregate workspace file and byte budgets deterministically before extraction,
    // preserving files already within budget so proven positive findings survive.
    let ws_byte_limit =
        effective_workspace_byte_limit(config.limits, config.budget.max_memory_bytes);
    let mut budget_notifications: Vec<ScanNotification> = Vec::new();
    let mut bounded_owned: Option<DetMap<RepoPath, String>> = None;
    {
        let mut total_bytes = 0usize;
        let mut file_count = 0usize;
        let mut omitted_files = 0usize;
        let mut omitted_bytes = 0usize;
        for (p, src) in normalized_files {
            let over_files = file_count >= config.limits.max_workspace_files;
            let over_bytes = total_bytes.saturating_add(src.len()) > ws_byte_limit;
            if over_files || over_bytes {
                omitted_files += 1;
                omitted_bytes = omitted_bytes.saturating_add(src.len());
                if omitted_files <= MAX_TRUNCATION_FILE_NOTIFICATIONS {
                    budget_notifications.push(ScanNotification::FileSkipped {
                        path: p.clone(),
                        reason: fouine_core::SkipReason::ResourceLimit,
                        detail: if over_files {
                            "workspace file count limit exceeded".into()
                        } else {
                            "aggregate workspace byte budget exceeded".into()
                        },
                    });
                }
                continue;
            }
            file_count += 1;
            total_bytes = total_bytes.saturating_add(src.len());
        }
        if omitted_files > 0 {
            let mut kept = DetMap::new();
            let mut bytes = 0usize;
            let mut count = 0usize;
            for (p, src) in normalized_files {
                if count >= config.limits.max_workspace_files
                    || bytes.saturating_add(src.len()) > ws_byte_limit
                {
                    continue;
                }
                count += 1;
                bytes = bytes.saturating_add(src.len());
                kept.insert(p.clone(), src.clone());
            }
            budget_notifications.push(ScanNotification::BoundaryUnresolved {
                descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                path: workspace_boundary_path(),
                detail: format!(
                    "Aggregate workspace budget exceeded (max {ws_byte_limit} bytes, {} files): {omitted_files} files ({omitted_bytes} bytes) omitted",
                    config.limits.max_workspace_files
                ),
            });
            bounded_owned = Some(kept);
        }
    }
    let active_files: &DetMap<RepoPath, String> =
        bounded_owned.as_ref().unwrap_or(normalized_files);
    let effective_cfg_storage: Option<ScanConfig> = if budget_notifications.is_empty() {
        None
    } else {
        let mut c = config.clone();
        c.extra_notifications.extend(budget_notifications.clone());
        Some(c)
    };
    let effective_cfg: &ScanConfig = effective_cfg_storage.as_ref().unwrap_or(config);

    let local_cas = effective_cfg.cache_dir.as_ref().map(LocalCas::new);
    let (mut units, mut recomputed_units, mut cached_units) =
        extract_code_units(active_files, pack, effective_cfg, true, local_cas.as_ref());
    // Evaluate standalone Shell graph rules BEFORE appending IaC units so `ShellIssue` nodes
    // extracted on Dockerfile/CI units are never evaluated twice.
    pack.evaluate_standalone_shell_units(&mut units, effective_cfg.limits);

    let (mut iac_units, iac_invocation_digest) =
        extract_or_load_iac_units(active_files, pack, effective_cfg, local_cas.as_ref());
    let iac_units_count = iac_units.len();
    units.append(&mut iac_units);
    let taint_langs = active_taint_languages(pack);
    let (cst_recomputed, cst_cached) = apply_cst_rules_to_units(
        &mut units,
        active_files,
        pack,
        &taint_langs,
        effective_cfg.debug_disable_prefilter,
        effective_cfg.budget.jobs.max(1),
        local_cas.as_ref(),
    );
    recomputed_units += cst_recomputed;
    cached_units += cst_cached;
    units.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(ref cas) = local_cas {
        cas.clear_in_memory_stage1_caches();
    }

    let (graph, solved) = if pack.taint_specs.is_empty() {
        (
            SymbolGraph::build(&[], config.limits.max_dispatch_targets),
            fouine_taint::TaintSolveOutput::default(),
        )
    } else {
        let scip_overrides = config
            .scip_index
            .as_deref()
            .map(load_scip_overrides)
            .unwrap_or_default();
        let graph = SymbolGraph::build_taking_callables_with_scip(
            &mut units,
            config.limits.max_dispatch_targets,
            scip_overrides,
        );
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
        (graph, solved)
    };

    if let Some(ref cas) = local_cas {
        if !pack.taint_specs.is_empty()
            && (solved.stats.recomputed_sccs > 0 || !cas.has_summary_pack())
        {
            let _ = cas.flush_summary_pack();
        }
        cas.clear_in_memory_summary_cache();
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
                summary_pack_refs: cas.read_summary_pack_refs(),
                signature: None,
            };
            let _ = cas.save_manifest("latest", &manifest);
        }
    }

    let ast_meta = pack.ast_rule_meta_for_ids(
        units
            .iter()
            .flat_map(|u| u.ast_findings.iter().map(|f| f.rule_id.as_str())),
    );
    let mut findings = stitch_findings(
        &units,
        active_files,
        &graph,
        &solved,
        &pack.taint_specs,
        &ast_meta,
    );
    {
        use rayon::prelude::*;
        let has_secrets = !pack.secret_rules.is_empty();
        let sec_jobs = effective_cfg.budget.jobs.max(1);
        let file_vec: Vec<(&RepoPath, &String)> = active_files
            .iter()
            .filter(|(_, src)| has_secrets || fouine_core::contains_suppression_hint(src))
            .collect();
        if sec_jobs <= 1 || file_vec.len() < 32 {
            for (p, src) in file_vec {
                findings.extend(pack.scan_secrets_as_findings(p.as_str(), src));
            }
        } else {
            let secret_batches: Vec<Vec<fouine_taint::Finding>> = file_vec
                .into_par_iter()
                .map(|(p, src)| pack.scan_secrets_as_findings(p.as_str(), src))
                .collect();
            for batch in secret_batches {
                findings.extend(batch);
            }
        }
    }
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.region.cmp(&b.region))
            .then_with(|| a.code_flow.len().cmp(&b.code_flow.len()))
            .then_with(|| a.match_based_id.cmp(&b.match_based_id))
    });
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.path == b.path && a.region == b.region);
    let ignore_notices = apply_repo_ignores_audited(
        &mut findings,
        &effective_cfg.ignores,
        effective_cfg.reference_date.as_deref(),
        if effective_cfg.ignores.is_empty() {
            None
        } else {
            Some(pack.known_rule_ids_ref())
        },
    );

    let mut notifications: Vec<ScanNotification> = effective_cfg.extra_notifications.clone();
    for notice in ignore_notices {
        notifications.push(ScanNotification::Info {
            descriptor_id: notice.kind.descriptor_id().into(),
            detail: notice.detail,
        });
    }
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
        effective_scope: if effective_cfg.partial_scope {
            "partial"
        } else {
            "full"
        }
        .into(),
        base_commit_sha: effective_cfg.base_commit_sha.clone(),
        base_manifest_digest: None,
        rulepack_digest: format!("blake3:{}", pack.rpack_digest.to_hex()),
        total_units: units.len(),
        recomputed_units,
        recomputed_sccs: solved.stats.recomputed_sccs,
        early_cutoff_hits: solved.stats.early_cutoff_hits,
        excluded_paths: effective_cfg.exclude_paths.clone(),
        target_paths: effective_cfg.target_paths.clone(),
    };

    let mut sarif = SarifLog::from_scan(&SarifBuildInput {
        engine_version: &config.engine_version,
        engine_digest: engine_digest(),
        rulepack_digest: pack.rpack_digest,
        rulepacks: &config.rulepacks,
        findings: &findings,
        notifications: &notifications,
        coverage,
        execution_successful: true,
    });
    sarif.attach_rule_tags(&pack.rule_tags_map());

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
        iac_invocation_digest,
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

    let code_only = !pack_has_iac_rules(pack)
        && pack.secret_rules.is_empty()
        && !pack.contains_rule_id("H-META-001");
    let (mut entries, discovery) = collect_workspace_file_paths(
        root,
        targets,
        &config.exclude_paths,
        config.limits.max_ignore_file_bytes,
    )?;
    if code_only {
        entries.retain(|(repo_path, abs_path)| {
            frontend_for_path(repo_path).is_some() || has_supported_shebang(abs_path, repo_path)
        });
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let max = config.limits.max_file_bytes;
    let ws_byte_limit =
        effective_workspace_byte_limit(config.limits, config.budget.max_memory_bytes);
    let ignore_digest = discovery.combined_digest();
    let mut settings = config.clone();
    settings.partial_scope |= !targets.is_empty();
    if !targets.is_empty() {
        let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut tpaths: Vec<String> = targets
            .iter()
            .filter_map(|t| {
                let abs = if t.is_absolute() {
                    t.clone()
                } else {
                    root.join(t)
                };
                let canon = fs::canonicalize(abs).ok()?;
                let rel = canon.strip_prefix(&canonical_root).ok()?;
                Some(rel.to_string_lossy().replace('\\', "/"))
            })
            .filter(|s| !s.is_empty())
            .collect();
        tpaths.sort();
        tpaths.dedup();
        settings.target_paths = tpaths;
    }
    if !discovery.excluded_paths.is_empty() {
        settings.exclude_paths.extend(discovery.excluded_paths);
        settings.exclude_paths.sort();
        settings.exclude_paths.dedup();
    }
    settings.extra_notifications.extend(discovery.notifications);

    if entries.len() > settings.limits.max_workspace_files {
        let overflow = entries.split_off(settings.limits.max_workspace_files);
        let overflow_count = overflow.len();
        for (p, _) in overflow.into_iter().take(MAX_TRUNCATION_FILE_NOTIFICATIONS) {
            settings
                .extra_notifications
                .push(skipped_input(p, fouine_core::SkipReason::ResourceLimit));
        }
        settings
            .extra_notifications
            .push(ScanNotification::BoundaryUnresolved {
                descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                path: workspace_boundary_path(),
                detail: format!(
                    "Workspace file limit exceeded ({}): {overflow_count} files omitted",
                    settings.limits.max_workspace_files
                ),
            });
    }

    let Some(cache_dir) = config.cache_dir.as_ref() else {
        let inputs = read_inputs_bounded(entries, max, ws_byte_limit);
        settings.extra_notifications.extend(
            inputs
                .skipped
                .into_iter()
                .map(|(p, why)| skipped_input(p, why)),
        );
        settings.extra_notifications.extend(inputs.notifications);
        return Ok(scan_workspace_in_memory(&inputs.files, pack, &settings));
    };

    let cas = LocalCas::new(cache_dir);
    let mut stat_cache = cas.load_stat_cache();
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    // Parallel stat pass: unchanged files reuse their cached BLAKE3 hash without opening the file!
    struct FileCheck {
        repo_path: RepoPath,
        abs_path: PathBuf,
        stat_key: String,
        actual_len: usize,
        content_hash: [u8; 32],
        new_stat: Option<StatEntry>,
        loaded_text: Option<String>,
    }

    let mut gaps = WorkspaceInputs::default();
    let admitted = admit_inputs(entries, max, ws_byte_limit, &mut gaps);
    let admit_had_boundary = gaps.truncated;
    settings.extra_notifications.extend(
        gaps.skipped
            .into_iter()
            .map(|(p, why)| skipped_input(p, why)),
    );
    settings.extra_notifications.extend(gaps.notifications);
    let checks: Vec<_> = admitted
        .into_par_iter()
        .map(|(repo_path, abs_path, meta)| {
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
                return Ok(FileCheck {
                    repo_path,
                    abs_path,
                    stat_key,
                    actual_len: usize::try_from(len).unwrap_or(usize::MAX),
                    content_hash: prev.content_hash,
                    new_stat: None,
                    loaded_text: None,
                });
            }

            let (text, fd_stat) = read_input_with_meta(&abs_path, max)
                .map_err(|why| skipped_input(repo_path.clone(), why))?;
            let content_hash =
                *ContentDigest::hash("fouine.file.v1", &[text.as_bytes()]).as_bytes();
            let actual_len = text.len();
            let new_stat = fd_stat.map(|(fd_mtime_secs, fd_mtime_nanos, fd_len)| StatEntry {
                mtime_secs: fd_mtime_secs,
                mtime_nanos: fd_mtime_nanos,
                len: fd_len,
                content_hash,
            });
            Ok(FileCheck {
                repo_path,
                abs_path,
                stat_key,
                actual_len,
                content_hash,
                new_stat,
                loaded_text: Some(text),
            })
        })
        .collect();

    let mut checked = Vec::with_capacity(checks.len());
    let mut actual_total = 0usize;
    let mut extra_omitted = 0usize;
    let mut extra_omitted_bytes = 0usize;
    for result in checks {
        match result {
            Ok(check) => {
                if actual_total.saturating_add(check.actual_len) > ws_byte_limit {
                    extra_omitted += 1;
                    extra_omitted_bytes = extra_omitted_bytes.saturating_add(check.actual_len);
                    if extra_omitted <= MAX_TRUNCATION_FILE_NOTIFICATIONS {
                        settings.extra_notifications.push(skipped_input(
                            check.repo_path,
                            fouine_core::SkipReason::ResourceLimit,
                        ));
                    }
                    continue;
                }
                actual_total = actual_total.saturating_add(check.actual_len);
                checked.push(check);
            }
            Err(skip) => settings.extra_notifications.push(skip),
        }
    }
    if extra_omitted > 0 && !admit_had_boundary {
        settings
            .extra_notifications
            .push(ScanNotification::BoundaryUnresolved {
                descriptor_id: DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                path: workspace_boundary_path(),
                detail: format!(
                    "Aggregate workspace byte budget exceeded ({ws_byte_limit} bytes): {extra_omitted} files ({extra_omitted_bytes} bytes) omitted after concurrent growth"
                ),
            });
    }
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

    let snapshot_key =
        compute_workspace_snapshot_key(&tree_entries, pack, &settings, ignore_digest);
    if let Some(raw) = cas.get_workspace_snapshot(snapshot_key)
        && let Ok(snap) = serde_json::from_slice::<CachedWorkspaceScan>(&raw)
    {
        if stat_dirty {
            let _ = cas.save_stat_cache(&stat_cache);
        }
        let coverage = HibouCoverage {
            mode: "incremental-equivalent".into(),
            effective_scope: if settings.partial_scope {
                "partial"
            } else {
                "full"
            }
            .into(),
            base_commit_sha: settings.base_commit_sha.clone(),
            base_manifest_digest: None,
            rulepack_digest: format!("blake3:{}", pack.rpack_digest.to_hex()),
            total_units: snap.total_units,
            recomputed_units: 0,
            recomputed_sccs: 0,
            early_cutoff_hits: snap.total_sccs,
            excluded_paths: settings.exclude_paths.clone(),
            target_paths: settings.target_paths.clone(),
        };
        let mut sarif = SarifLog::from_scan(&SarifBuildInput {
            engine_version: &config.engine_version,
            engine_digest: engine_digest(),
            rulepack_digest: pack.rpack_digest,
            rulepacks: &config.rulepacks,
            findings: &snap.findings,
            notifications: &snap.notifications,
            coverage,
            execution_successful: true,
        });
        sarif.attach_rule_tags(&pack.rule_tags_map());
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
            iac_invocation_digest: snap.iac_invocation_digest,
        });
    }

    // Snapshot miss: read any remaining stat-hit files in parallel and run incremental Stage 1+2.
    let loaded: Vec<_> = checked
        .into_par_iter()
        .map(|item| {
            let text = item
                .loaded_text
                .map_or_else(|| read_input(&item.abs_path, max), Ok);
            (item.repo_path, text)
        })
        .collect();
    let mut files = DetMap::new();
    let mut cacheable = true;
    let mut loaded_bytes = 0usize;
    for (path, result) in loaded {
        match result {
            Ok(text) => {
                if loaded_bytes.saturating_add(text.len()) > ws_byte_limit {
                    cacheable = false;
                }
                loaded_bytes = loaded_bytes.saturating_add(text.len());
                files.insert(path, text);
            }
            Err(why) => {
                settings.extra_notifications.push(skipped_input(path, why));
                cacheable = false;
            }
        }
    }
    let out = scan_workspace_in_memory(&files, pack, &settings);
    if !cacheable {
        if let Some(max_bytes) = config.max_cache_bytes {
            let _ = cas.evict_to_max_bytes(max_bytes);
        }
        return Ok(out);
    }
    let snap = CachedWorkspaceScan {
        findings: out.findings.clone(),
        notifications: out.notifications.clone(),
        total_units: out.total_units,
        code_units: out.recomputed_units + out.cached_units,
        iac_units: out.iac_units,
        total_sccs: out.stats.total_sccs,
        iac_invocation_digest: out.iac_invocation_digest,
    };
    if let Ok(bytes) = serde_json::to_vec(&snap) {
        let _ = cas.put_workspace_snapshot(snapshot_key, &bytes);
    }
    if stat_dirty {
        let _ = cas.save_stat_cache(&stat_cache);
    }
    if let Some(max_bytes) = config.max_cache_bytes {
        let _ = cas.evict_to_max_bytes(max_bytes);
    }
    Ok(out)
}

fn compute_workspace_snapshot_key(
    sorted_files: &[(RepoPath, [u8; 32])],
    pack: &CompiledRulePack,
    config: &ScanConfig,
    ignore_digest: ContentDigest,
) -> ContentDigest {
    let mut buf = Vec::with_capacity(sorted_files.len() * 64 + 512);
    buf.extend_from_slice(engine_digest().as_bytes());
    buf.extend_from_slice(pack.rpack_digest.as_bytes());
    buf.extend_from_slice(ignore_digest.as_bytes());
    buf.push(u8::from(config.debug_disable_prefilter));
    if let Ok(cfg_bytes) = serde_json::to_vec(&(
        &config.engine_version,
        &config.limits,
        &config.base_commit_sha,
        &config.exclude_paths,
        &config.ignores,
        &config.reference_date,
        &config.rulepacks,
        config.partial_scope,
        &config.target_paths,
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
    ContentDigest::hash("fouine.workspace.snapshot.v4", &[&buf])
}

fn empty_unit_facts(
    path: &RepoPath,
    language: fouine_ir::LanguageId,
    content_digest: ContentDigest,
) -> UnitFacts {
    UnitFacts {
        file_id: fouine_core::FileId::from_path(path),
        path: path.clone(),
        language,
        content_digest,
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

fn active_taint_languages(pack: &CompiledRulePack) -> fouine_core::DetSet<fouine_ir::LanguageId> {
    if pack.taint_specs.iter().any(|s| s.languages.is_empty()) {
        return [
            fouine_ir::LanguageId::Java,
            fouine_ir::LanguageId::Go,
            fouine_ir::LanguageId::Rust,
            fouine_ir::LanguageId::TypeScript,
            fouine_ir::LanguageId::Python,
            fouine_ir::LanguageId::CSharp,
            fouine_ir::LanguageId::Kotlin,
            fouine_ir::LanguageId::Php,
            fouine_ir::LanguageId::C,
            fouine_ir::LanguageId::Cpp,
            fouine_ir::LanguageId::Ruby,
            fouine_ir::LanguageId::Shell,
        ]
        .into_iter()
        .collect();
    }
    pack.taint_specs
        .iter()
        .flat_map(|s| s.languages.iter().copied())
        .collect()
}

fn is_active_taint_unit(
    lang: fouine_ir::LanguageId,
    path: &RepoPath,
    taint_langs: &fouine_core::DetSet<fouine_ir::LanguageId>,
) -> bool {
    taint_langs.contains(&lang)
        || (lang == fouine_ir::LanguageId::C
            && fouine_ir::LanguageId::is_c_header_path(Some(path.as_str()))
            && taint_langs.contains(&fouine_ir::LanguageId::Cpp))
}

fn pack_has_iac_rules(pack: &CompiledRulePack) -> bool {
    pack.rules.iter().any(|r| {
        matches!(r.mode, fouine_rules::RuleMode::Graph(_))
            || r.languages.iter().any(|l| {
                matches!(
                    l,
                    fouine_ir::LanguageId::Helm
                        | fouine_ir::LanguageId::Kubernetes
                        | fouine_ir::LanguageId::Terraform
                        | fouine_ir::LanguageId::Dockerfile
                )
            })
    })
}

fn is_global_boundary_id(descriptor_id: &str) -> bool {
    descriptor_id == DiagnosticCode::ResourceBudgetExceeded.as_str()
        || descriptor_id == DiagnosticCode::GraphJoinLimit.as_str()
        || descriptor_id == DiagnosticCode::IgnoreFileLimit.as_str()
}

fn extract_or_load_iac_units(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
    cas: Option<&LocalCas>,
) -> (Vec<UnitFacts>, Option<ContentDigest>) {
    let has_script_hosts = pack.has_cst_or_dynamic_taint_rules()
        && files.keys().any(|p| {
            fouine_iac::is_dockerfile_path(p)
                || fouine_iac::is_github_actions_path(p)
                || fouine_iac::is_gitlab_ci_path(p)
        });
    if !pack_has_iac_rules(pack) && !pack.contains_rule_id("H-META-001") && !has_script_hosts {
        return (Vec::new(), None);
    }
    let global_incomplete = config.partial_scope
        || config.extra_notifications.iter().any(|n| match n {
            ScanNotification::ConfigError { .. } => true,
            ScanNotification::BoundaryUnresolved {
                descriptor_id,
                path,
                ..
            } => path.as_str() == "<workspace>" || is_global_boundary_id(descriptor_id),
            ScanNotification::FileSkipped { .. } | ScanNotification::Info { .. } => false,
        });
    let mut skipped_paths: Vec<&RepoPath> = config
        .extra_notifications
        .iter()
        .filter_map(|n| match n {
            ScanNotification::FileSkipped { path, .. } => Some(path),
            ScanNotification::BoundaryUnresolved { path, .. } if path.as_str() != "<workspace>" => {
                Some(path)
            }
            _ => None,
        })
        .collect();
    skipped_paths.sort();
    skipped_paths.dedup();
    let inv_key =
        fouine_iac::IacInvocationKey::from_workspace_files("workspace", files, Vec::new());
    let inv_digest = (!inv_key.input_digests.is_empty()).then(|| inv_key.digest());
    let iac_key = cas.map(|_| {
        let mut buf = Vec::new();
        buf.extend_from_slice(engine_digest().as_bytes());
        buf.extend_from_slice(pack.rpack_digest.as_bytes());
        buf.push(u8::from(global_incomplete));
        buf.push(u8::from(config.debug_disable_prefilter));
        // A cached render must obey this scan's resource limits, exclusions, and scoped skips.
        buf.extend_from_slice(&serde_json::to_vec(&config.limits).expect("numeric fuel limits"));
        buf.extend_from_slice(
            &serde_json::to_vec(&config.exclude_paths).expect("serializable exclude paths"),
        );
        for sp in &skipped_paths {
            buf.extend_from_slice(sp.as_str().as_bytes());
            buf.push(0);
        }
        buf.push(0xff);
        if let Some(d) = inv_digest {
            buf.extend_from_slice(d.as_bytes());
        }
        ContentDigest::hash("fouine.iac.workspace.v15", &[&buf])
    });

    if let (Some(cas), Some(key)) = (cas, iac_key)
        && let Some(hit) = cas.get_iac_units(key)
    {
        return (hit, inv_digest);
    }

    let known_ids = if inv_key.input_digests.is_empty() {
        None
    } else {
        Some(pack.known_rule_ids_ref())
    };
    let (mut iac_units, embedded_snippets) =
        fouine_iac::analyze_iac_workspace_with_snippets(files, config.limits, known_ids);
    fouine_iac::k8s::invalidate_policy_absence_for_inputs(
        &mut iac_units,
        global_incomplete,
        &skipped_paths,
        &config.exclude_paths,
    );
    fouine_iac::terraform::invalidate_terraform_absence_for_inputs(
        &mut iac_units,
        global_incomplete,
        &skipped_paths,
        &config.exclude_paths,
    );
    pack.evaluate_iac_graph_rules_with_limits(&mut iac_units, config.limits);
    pack.evaluate_embedded_snippets(
        &mut iac_units,
        &embedded_snippets,
        config.limits,
        config.debug_disable_prefilter,
        ts_language_for_id,
        |lang, path, vsrc| {
            let fe = frontend_for_language(lang)?;
            let models = pack.taint_models.models_for_unit(lang, path);
            let mut u = fe.extract_unit_facts(&ExtractionInput {
                path,
                normalized_source: vsrc,
                limits: config.limits,
                known_rule_ids: known_ids,
                taint_models: models.as_deref(),
            });
            u.redact_literals();
            Some(u)
        },
    );
    if let (Some(cas), Some(key)) = (cas, iac_key) {
        let mut persisted = iac_units.clone();
        for u in &mut persisted {
            u.resources.clear();
        }
        let _ = cas.put_iac_units(key, &persisted);
    }
    (iac_units, inv_digest)
}

fn extract_code_units(
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    config: &ScanConfig,
    allow_cst_fast_path: bool,
    cas: Option<&LocalCas>,
) -> (Vec<UnitFacts>, usize, usize) {
    let taint_langs = active_taint_languages(pack);
    let shell_has_graph_rules = pack.has_graph_rules_for_lang(fouine_ir::LanguageId::Shell);
    let mut cached_out = Vec::new();
    let mut cst_fast_units = Vec::new();
    let mut work_items: Vec<WorkItem<(&str, ContentDigest)>> = Vec::new();

    for (path, src) in files {
        let Some(frontend) = frontend_for_path_and_source(path, Some(src)) else {
            continue;
        };
        let lang = frontend.language_id();
        if allow_cst_fast_path
            && !is_active_taint_unit(lang, path, &taint_langs)
            && !(lang == fouine_ir::LanguageId::Shell && shell_has_graph_rules)
        {
            let content_digest = ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]);
            if src.len() > config.limits.max_file_bytes {
                let mut skipped = empty_unit_facts(path, lang, content_digest);
                skipped.skipped = Some(fouine_core::SkipReason::TooLarge);
                cst_fast_units.push(skipped);
                continue;
            }
            let mut lite = empty_unit_facts(path, lang, content_digest);
            if fouine_core::contains_suppression_hint(src) {
                let outcome = fouine_core::extract_suppressions(
                    src,
                    Some(pack.known_rule_ids_ref()),
                    fouine_core::SuppressionPolicy::RequireJustification,
                );
                lite.suppressions = outcome.records;
                lite.invalid_suppression_lines = outcome
                    .invalid_notices
                    .into_iter()
                    .map(|n| (n.line, n.message))
                    .collect();
            }
            cst_fast_units.push(lite);
            continue;
        }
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
            && let Some(mut hit) = cas.get_unit_facts(unit_key)
        {
            if fouine_core::contains_suppression_hint(src) {
                let outcome = fouine_core::extract_suppressions(
                    src,
                    Some(pack.known_rule_ids_ref()),
                    fouine_core::SuppressionPolicy::RequireJustification,
                );
                hit.suppressions = outcome.records;
                hit.invalid_suppression_lines = outcome
                    .invalid_notices
                    .into_iter()
                    .map(|n| (n.line, n.message))
                    .collect();
            }
            cached_out.push(hit);
            continue;
        }
        let cost = (src.len() as u64).saturating_mul(frontend.cost_weight());
        work_items.push(WorkItem {
            path: path.clone(),
            estimated_cost: cost,
            payload: (src.as_str(), unit_key),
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
    let tracked_source_bytes: u64 = work_items
        .iter()
        .map(|item| item.payload.0.len() as u64)
        .sum();
    bp.add_bytes(tracked_source_bytes);

    let known_ids = if work_items.is_empty() {
        None
    } else {
        Some(pack.known_rule_ids_ref())
    };
    let extracted = run_lpt_stage1(
        work_items,
        config.budget,
        &bp,
        |path, (src, key), _arena| {
            let frontend =
                frontend_for_path_and_source(path, Some(src)).expect("filtered frontend exists");
            let lang_models = pack
                .taint_models
                .models_for_unit(frontend.language_id(), path);
            let mut facts = frontend.extract_unit_facts(&ExtractionInput {
                path,
                normalized_source: src,
                limits: config.limits,
                known_rule_ids: known_ids,
                taint_models: lang_models.as_deref(),
            });
            facts.redact_literals();
            (*key, facts)
        },
    );
    bp.sub_bytes(tracked_source_bytes);

    if let Some(cas) = cas
        && allow_cst_fast_path
        && cached_count == 0
        && recomputed_count > 0
        && !cas.has_unit_packs()
    {
        let mut flush_refs: Vec<(ContentDigest, usize)> = Vec::with_capacity(extracted.len());
        for (_path, (key, facts)) in extracted {
            let idx = cached_out.len();
            cached_out.push(facts);
            flush_refs.push((key, idx));
        }
        let borrowed: Vec<(ContentDigest, &UnitFacts)> = flush_refs
            .iter()
            .map(|(key, idx)| (*key, &cached_out[*idx]))
            .collect();
        let _ = cas.flush_unit_facts_borrowed(&borrowed);
    } else {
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
    }

    cached_out.extend(cst_fast_units);
    cached_out.sort_by(|a, b| a.path.cmp(&b.path));
    (cached_out, recomputed_count, cached_count)
}

fn ts_language_for_id(lang: fouine_ir::LanguageId) -> Option<tree_sitter::Language> {
    match lang {
        fouine_ir::LanguageId::Java => Some(fouine_lang_java::tree_sitter_language()),
        fouine_ir::LanguageId::Go => Some(fouine_lang_go::tree_sitter_language()),
        fouine_ir::LanguageId::Rust => Some(fouine_lang_rust::tree_sitter_language()),
        fouine_ir::LanguageId::TypeScript => Some(fouine_lang_ts::tree_sitter_language(
            &RepoPath::new("embedded.ts").expect("valid"),
        )),
        fouine_ir::LanguageId::Python => Some(fouine_lang_python::tree_sitter_language()),
        fouine_ir::LanguageId::CSharp => Some(fouine_lang_csharp::tree_sitter_language()),
        fouine_ir::LanguageId::Kotlin => Some(fouine_lang_kotlin::tree_sitter_language()),
        fouine_ir::LanguageId::Php => Some(fouine_lang_php::tree_sitter_language()),
        fouine_ir::LanguageId::C | fouine_ir::LanguageId::Cpp => {
            Some(fouine_lang_cpp::tree_sitter_language())
        }
        fouine_ir::LanguageId::Ruby => Some(fouine_lang_ruby::tree_sitter_language()),
        fouine_ir::LanguageId::Shell => Some(fouine_lang_shell::tree_sitter_language()),
        _ => None,
    }
}

fn ts_language_for_path_and_source(
    path: &RepoPath,
    src_head: Option<&str>,
) -> Option<(fouine_ir::LanguageId, tree_sitter::Language)> {
    if let Some(target) = fouine_ir::script::resolve_standalone_script(path, src_head)
        && let Some(lang) = target.language_id()
    {
        if lang == fouine_ir::LanguageId::TypeScript {
            return Some((lang, fouine_lang_ts::tree_sitter_language(path)));
        }
        return ts_language_for_id(lang).map(|tl| (lang, tl));
    }
    ts_language_for_path(path)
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
        "cs" => Some((
            fouine_ir::LanguageId::CSharp,
            fouine_lang_csharp::tree_sitter_language(),
        )),
        "kt" | "kts" => Some((
            fouine_ir::LanguageId::Kotlin,
            fouine_lang_kotlin::tree_sitter_language(),
        )),
        "php" | "phtml" => Some((
            fouine_ir::LanguageId::Php,
            fouine_lang_php::tree_sitter_language(),
        )),
        "c" | "h" => Some((
            fouine_ir::LanguageId::C,
            fouine_lang_cpp::tree_sitter_language(),
        )),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some((
            fouine_ir::LanguageId::Cpp,
            fouine_lang_cpp::tree_sitter_language(),
        )),
        "rb" => Some((
            fouine_ir::LanguageId::Ruby,
            fouine_lang_ruby::tree_sitter_language(),
        )),
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "ash" => Some((
            fouine_ir::LanguageId::Shell,
            fouine_lang_shell::tree_sitter_language(),
        )),
        _ => None,
    }
}

fn apply_cst_rules_to_units(
    units: &mut [UnitFacts],
    files: &DetMap<RepoPath, String>,
    pack: &CompiledRulePack,
    taint_langs: &fouine_core::DetSet<fouine_ir::LanguageId>,
    disable_prefilter: bool,
    jobs: usize,
    cas: Option<&LocalCas>,
) -> (usize, usize) {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let has_top_level_regex = pack.has_top_level_regex_rules();
    let has_cst_or_taint_or_regex = pack.has_cst_or_dynamic_taint_rules() || has_top_level_regex;
    if !has_cst_or_taint_or_regex {
        let fast_count = units
            .iter()
            .filter(|u| {
                !is_active_taint_unit(u.language, &u.path, taint_langs)
                    && frontend_for_path(&u.path).is_some()
            })
            .count();
        return (fast_count, 0);
    }

    let eng = engine_digest();
    let cst_dirty = AtomicBool::new(false);
    let cst_only_recomputed = AtomicUsize::new(0);
    let cst_only_cached = AtomicUsize::new(0);

    let run_one = |unit: &mut UnitFacts| {
        if matches!(
            unit.language,
            fouine_ir::LanguageId::Dockerfile
                | fouine_ir::LanguageId::Kubernetes
                | fouine_ir::LanguageId::Helm
                | fouine_ir::LanguageId::Terraform
        ) {
            return;
        }
        let is_cst_only_code_unit = !is_active_taint_unit(unit.language, &unit.path, taint_langs)
            && unit.language != fouine_ir::LanguageId::Unknown;
        if unit.skipped.is_some() {
            if is_cst_only_code_unit {
                cst_only_recomputed.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let Some(src) = files.get(&unit.path) else {
            return;
        };
        let Some((lang, ts_lang)) = ts_language_for_path_and_source(&unit.path, Some(src)) else {
            return;
        };
        let cst_key = cas.map(|_| {
            ContentDigest::hash(
                "fouine.cst.unit.v4",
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
            if is_cst_only_code_unit {
                cst_only_cached.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if is_cst_only_code_unit {
            cst_only_recomputed.fetch_add(1, Ordering::Relaxed);
        }

        let rel_path = unit.path.as_str();
        let mut cands: Vec<AstFindingCandidate> = Vec::new();
        let mut all_matches = if has_top_level_regex {
            pack.match_top_level_regex_rules(lang, Some(rel_path), src)
        } else {
            Vec::new()
        };
        if pack.needs_cst_parse_for_path(lang, Some(rel_path), src, disable_prefilter) {
            let mut parser = tree_sitter::Parser::new();
            if parser.set_language(&ts_lang).is_ok()
                && let Some(tree) = parser.parse(src, None)
            {
                all_matches.extend(pack.match_all_cst_and_dynamic_taint_rules(
                    &tree,
                    lang,
                    Some(rel_path),
                    src,
                    disable_prefilter,
                ));
            }
        }
        for m in all_matches {
            let msg = pack
                .rule_message(m.rule_id.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("Pattern match for {}", m.rule_id));
            cands.push(AstFindingCandidate {
                rule_id: m.rule_id.as_str().to_string(),
                message: msg,
                callable_qname: format!("<cst:{}>", unit.path),
                span: m.span,
                normalized_match: fouine_ir::hash_normalized_match(&m.normalized_match),
                origin: None,
                dependencies: Some(fouine_ir::FindingDependencies {
                    scope: fouine_ir::FindingDependencyKind::File,
                    scope_path: None,
                    files: vec![unit.path.clone()],
                }),
            });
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
    (
        cst_only_recomputed.load(Ordering::Relaxed),
        cst_only_cached.load(Ordering::Relaxed),
    )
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
        "fouine.engine.v2",
        &[
            ENGINE_IR_VERSION.as_bytes(),
            fouine_core::ENGINE_VERSION.as_bytes(),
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
            .find(|f| f.rule_id.as_str() == "H-GO-008")
            .expect("H-GO-008 finding");
        assert_eq!(fg295.rule_name, "tls-skip-verify");
        let ft095 = out
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == "H-TS-009")
            .expect("H-TS-009 finding");
        assert_eq!(ft095.rule_name, "dynamic-eval");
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
        assert!(!paths.contains(&"nested_repo/main.go"), "paths: {paths:?}");
        assert!(is_workspace_file_eligible(
            &dir,
            &RepoPath::new("src/ok.go").unwrap(),
            &[]
        ));
        assert!(!is_workspace_file_eligible(
            &dir,
            &RepoPath::new("target/debug/gen.go").unwrap(),
            &[]
        ));
        assert!(!is_workspace_file_eligible(
            &dir,
            &RepoPath::new("ignored_dir/bad.go").unwrap(),
            &[]
        ));
        assert!(!is_workspace_file_eligible(
            &dir,
            &RepoPath::new("nested_repo/main.go").unwrap(),
            &[]
        ));
        assert!(!is_workspace_file_eligible(
            &dir,
            &RepoPath::new("src/ok.go").unwrap(),
            &["src/**".into()]
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helm_cache_respects_render_limits_even_for_the_final_literal() {
        let dir = std::env::temp_dir().join(format!("fouine-helm-limit-{}", std::process::id()));
        let cas = LocalCas::new(&dir);
        let pack = CompiledRulePack::embedded_default();
        let tpl = "apiVersion: v1\nkind: Pod\nmetadata: {name: worker}\n";
        let files = DetMap::from([
            (
                RepoPath::new("app/Chart.yaml").unwrap(),
                "name: app\n".into(),
            ),
            (RepoPath::new("app/values.yaml").unwrap(), "{}\n".into()),
            (RepoPath::new("app/templates/pod.yaml").unwrap(), tpl.into()),
        ]);
        let mut cfg = ScanConfig::default();
        cfg.limits.max_helm_rendered_bytes = tpl.len();
        let key = compute_workspace_snapshot_key(&[], &pack, &cfg, ContentDigest::zero());
        let (full, _) = extract_or_load_iac_units(&files, &pack, &cfg, Some(&cas));
        assert_eq!(full.len(), 1);
        assert!(!full[0].resources.is_empty());
        cfg.limits.max_helm_rendered_bytes -= 1;
        assert_ne!(
            key,
            compute_workspace_snapshot_key(&[], &pack, &cfg, ContentDigest::zero())
        );
        let (limited, _) = extract_or_load_iac_units(&files, &pack, &cfg, Some(&cas));
        assert_eq!(limited.len(), 1);
        assert_eq!(
            limited[0].skipped,
            Some(fouine_core::SkipReason::ResourceLimit)
        );
        assert!(limited[0].resources.is_empty());
        let _ = fs::remove_dir_all(dir);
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
        assert!(
            cold.findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-GO-008")
        );
        assert!(
            cold.findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-DOCKER-002")
        );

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
                .any(|f| f.rule_id.as_str() == "H-GO-008")
        );
        assert!(
            after_fix
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-DOCKER-002")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr015_p0_anf_chained_sinks_scan_all_args_and_go_multi_return() {
        let pack = CompiledRulePack::embedded_default();
        let cfg = ScanConfig::default();

        // 1. Go: 3-file chained exec.Command().CombinedOutput(), non-constant shell arg before tainted arg,
        //    chained db.Query().Scan(), chained http.Get().Body, and multi-value return slot 1.
        let mut go_files = DetMap::new();
        go_files.insert(
            RepoPath::new("handler.go").unwrap(),
            r#"package app
import (
    "database/sql"
    "net/http"
)
func handle(db *sql.DB, w http.ResponseWriter, r *http.Request) {
    cmd := r.FormValue("cmd")
    runChainedShell(cmd)

    shell := "/bin/sh"
    runWithVarShell(shell, cmd)

    q := r.URL.Query().Get("q")
    runChainedSQL(db, q)

    u := r.FormValue("url")
    fetchBody(u)

    _, second := splitReturn(cmd)
    runChainedShell(second)
}
"#
            .into(),
        );
        go_files.insert(
            RepoPath::new("router.go").unwrap(),
            r#"package app
func splitReturn(raw string) (string, string) {
    safe := "ok"
    return safe, raw
}
"#
            .into(),
        );
        go_files.insert(
            RepoPath::new("sink.go").unwrap(),
            r#"package app
import (
    "database/sql"
    "net/http"
    "os/exec"
)
func runChainedShell(script string) ([]byte, error) {
    return exec.Command("sh", "-c", script).CombinedOutput()
}
func runWithVarShell(shell, script string) error {
    return exec.Command(shell, "-c", script).Run()
}
func runChainedSQL(db *sql.DB, q string) error {
    var out string
    return db.Query("SELECT * FROM t WHERE k = '" + q + "'").Scan(&out)
}
func fetchBody(url string) any {
    return http.Get(url).Body
}
"#
            .into(),
        );
        let go_out = scan_workspace_in_memory(&go_files, &pack, &cfg);
        let go_rules: Vec<(&str, u32)> = go_out
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.region.start_line))
            .collect();
        assert!(
            go_out
                .findings
                .iter()
                .filter(|f| f.rule_id.as_str() == "H-GO-002")
                .count()
                >= 2,
            "expected H-GO-002 on both chained exec.Command().CombinedOutput() and var-shell exec.Command(shell, -c, script).Run(), got {go_rules:?}"
        );
        assert!(
            go_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-GO-001"),
            "expected H-GO-001 on chained db.Query(...).Scan(...), got {go_rules:?}"
        );
        assert!(
            go_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-GO-004"),
            "expected H-GO-004 on chained http.Get(...).Body, got {go_rules:?}"
        );

        // 2. Rust: both tainted binary `Command::new(cmd)` AND fluent builder `Command::new("sh").arg("-c").arg(cmd).arg(safe_flag).output()`
        let mut rs_files = DetMap::new();
        rs_files.insert(
            RepoPath::new("src/main.rs").unwrap(),
            r#"use std::process::Command;
fn handler_bin(Query(cmd): Query<String>) {
    let _ = Command::new(cmd).arg("-l").output();
}
fn handler_builder(Query(cmd): Query<String>) {
    let safe_flag = "--verbose";
    let _ = Command::new("sh").arg("-c").arg(cmd).arg(safe_flag).output();
}
"#
            .into(),
        );
        let rs_out = scan_workspace_in_memory(&rs_files, &pack, &cfg);
        assert!(
            rs_out
                .findings
                .iter()
                .filter(|f| f.rule_id.as_str() == "H-RUST-002")
                .count()
                >= 2,
            "expected H-RUST-002 on both Command::new(cmd) and Command::new(\"sh\").arg(\"-c\").arg(cmd).arg(safe_flag).output(), got {:?}",
            rs_out.findings
        );

        // 3. Java: chained Runtime.getRuntime().exec(cmd).waitFor(), plus SinkModel.receiver_suffixes
        //    precision (`resp.getWriter().println(cmd)` fires H-JAVA-006, `System.out.println(cmd)` does NOT!)
        let mut java_files = DetMap::new();
        java_files.insert(
            RepoPath::new("src/App.java").unwrap(),
            r#"package demo;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;
@RestController
public class App {
    @GetMapping("/run")
    public int run(@RequestParam String cmd, HttpServletResponse resp) throws Exception {
        System.out.println(cmd);
        resp.getWriter().println(cmd);
        return Runtime.getRuntime().exec(cmd).waitFor();
    }
}
"#
            .into(),
        );
        let java_out = scan_workspace_in_memory(&java_files, &pack, &cfg);
        assert!(
            java_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-JAVA-002"),
            "expected H-JAVA-002 on chained Runtime.getRuntime().exec(cmd).waitFor(), got {:?}",
            java_out.findings
        );
        let fj079: Vec<u32> = java_out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-JAVA-006")
            .map(|f| f.region.start_line)
            .collect();
        assert_eq!(
            fj079,
            vec![9],
            "expected H-JAVA-006 ONLY on resp.getWriter().println(cmd) (line 9), NOT on System.out.println(cmd) (line 8): {:?}",
            java_out.findings
        );

        // 4. TypeScript: chained db.query(sql).then(...)
        let mut ts_files = DetMap::new();
        ts_files.insert(
            RepoPath::new("src/app.ts").unwrap(),
            r#"function handler(req: any, db: any) {
    const id = req.query.id;
    return db.query("SELECT * FROM users WHERE id = " + id).then((r: any) => r);
}
"#
            .into(),
        );
        let ts_out = scan_workspace_in_memory(&ts_files, &pack, &cfg);
        assert!(
            ts_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-TS-001"),
            "expected H-TS-001 on chained db.query(sql).then(...), got {:?}",
            ts_out.findings
        );

        // 5. Python: chained cursor.execute(sql).fetchall(), plus sanitized input must stay clean
        let mut py_files = DetMap::new();
        py_files.insert(
            RepoPath::new("app.py").unwrap(),
            r#"def handler(cursor):
    name = request.args.get("name")
    safe_id = int(request.args.get("id"))
    cursor.execute("SELECT * FROM users WHERE id = " + safe_id)
    return cursor.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
"#
            .into(),
        );
        let py_out = scan_workspace_in_memory(&py_files, &pack, &cfg);
        let fp089_lines: Vec<u32> = py_out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-PY-001")
            .map(|f| f.region.start_line)
            .collect();
        assert_eq!(
            fp089_lines,
            vec![5],
            "expected H-PY-001 only on unsanitized chained execute().fetchall() (line 5), got {:?}",
            py_out.findings
        );
    }

    #[test]
    fn adr015_p1_closures_field_isolation_negated_guards_and_sibling_sinks() {
        let pack = CompiledRulePack::embedded_default();
        let cfg = ScanConfig::default();

        // 1. Go: goroutine closure sink, cross-file DTO field isolation (Dirty fires, Safe stays clean),
        //    negated early-return guard (`if !allowlist(x) { return }` & 1-hop `ok := allowlist(x); if !ok { return }`),
        //    sibling sink helpers (both having AnchorOrdinal(0)), and SourceHelper -> Caller -> SinkHelper attribution.
        let mut go_files = DetMap::new();
        go_files.insert(
            RepoPath::new("pkg/dto.go").unwrap(),
            r#"package pkg

import (
    "database/sql"
    "net/http"
)

type FilterReq struct {
    Dirty string
    Safe  string
}

func ReadUntrusted(r *http.Request) string {
    return r.URL.Query().Get("q")
}

func RunDirty(db *sql.DB, req FilterReq) {
    db.Query("SELECT * FROM t WHERE a = '" + req.Dirty + "'")
}

func RunSafe(db *sql.DB, req FilterReq) {
    db.Query("SELECT * FROM t WHERE a = '" + req.Safe + "'")
}

func SinkOne(db *sql.DB, q string) {
    db.Query(q)
}

func SinkTwo(db *sql.DB, q string) {
    db.Exec(q)
}
"#
            .into(),
        );
        go_files.insert(
            RepoPath::new("pkg/handler.go").unwrap(),
            r#"package pkg

import (
    "database/sql"
    "net/http"
    "os/exec"
)

func GoroutineSink(r *http.Request) {
    cmd := r.FormValue("cmd")
    go func() {
        exec.Command("sh", "-c", cmd).Run()
    }()
}

func DtoFieldIsolation(db *sql.DB, r *http.Request) {
    req := FilterReq{
        Dirty: r.FormValue("dirty"),
        Safe:  "constant",
    }
    RunDirty(db, req)
    RunSafe(db, req)
}

func NegatedEarlyReturnGuard(db *sql.DB, r *http.Request) {
    x := r.FormValue("x")
    if !allowlist.Contains(x) {
        return
    }
    db.Query("SELECT * FROM t WHERE x = '" + x + "'")
}

func OneHopNegatedGuard(db *sql.DB, r *http.Request) {
    y := r.FormValue("y")
    ok := allowlist.Contains(y)
    if !ok {
        return
    }
    db.Query("SELECT * FROM t WHERE y = '" + y + "'")
}

func SiblingSinksAndSourceHelper(db *sql.DB, r *http.Request) {
    q := ReadUntrusted(r)
    SinkOne(db, q)
    SinkTwo(db, q)
}
"#
            .into(),
        );
        let go_out = scan_workspace_in_memory(&go_files, &pack, &cfg);

        // Goroutine closure must trigger H-GO-002 with multi-hop witness
        let fg078: Vec<_> = go_out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-GO-002")
            .collect();
        assert_eq!(
            fg078.len(),
            1,
            "expected H-GO-002 inside goroutine closure, got {:?}",
            go_out.findings
        );
        assert!(
            fg078[0].code_flow.len() >= 2,
            "expected source->closure->sink code_flow, got {:?}",
            fg078[0].code_flow
        );

        // H-GO-001 must fire ONLY on RunDirty (dto.go:18), SinkOne (dto.go:26), SinkTwo (dto.go:30).
        // RunSafe (dto.go:22) and both negated guards (handler.go:30, 39) MUST NOT fire!
        let fg089_locs: Vec<(&str, u32)> = go_out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-GO-001")
            .map(|f| (f.path.as_str(), f.region.start_line))
            .collect();
        assert!(
            fg089_locs.contains(&("pkg/dto.go", 18)),
            "expected H-GO-001 on RunDirty (dto.go:18), got {fg089_locs:?}"
        );
        assert!(
            !fg089_locs.contains(&("pkg/dto.go", 22)),
            "RunSafe (dto.go:22) must NOT fire due to DTO field isolation, got {fg089_locs:?}"
        );
        assert!(
            fg089_locs.contains(&("pkg/dto.go", 26)) && fg089_locs.contains(&("pkg/dto.go", 30)),
            "both sibling helpers SinkOne (26) and SinkTwo (30) must fire without AnchorOrdinal(0) collision: {fg089_locs:?}"
        );
        assert!(
            !fg089_locs.iter().any(|(p, _)| *p == "pkg/handler.go"),
            "negated early-return guards in handler.go must suppress H-GO-001, got {fg089_locs:?}"
        );
        // SourceHelper -> Caller -> SinkOne must attribute source step to pkg/dto.go (ReadUntrusted)!
        let sink_one_finding = go_out
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == "H-GO-001" && f.region.start_line == 26)
            .unwrap();
        assert_eq!(
            sink_one_finding.code_flow[0].path.as_str(),
            "pkg/dto.go",
            "expected source step attributed to ReadUntrusted in pkg/dto.go, got {:?}",
            sink_one_finding.code_flow
        );

        // 2. TypeScript: higher-order Promise `.then(x => db.query(x))` callback sink
        let mut ts_files = DetMap::new();
        ts_files.insert(
            RepoPath::new("src/promise.ts").unwrap(),
            r#"function handler(req: any, db: any) {
    const p = fetchUser(req.query.id);
    p.then((val: any) => db.query("SELECT * FROM u WHERE id = " + val));
}
"#
            .into(),
        );
        let ts_out = scan_workspace_in_memory(&ts_files, &pack, &cfg);
        assert!(
            ts_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-TS-001"),
            "expected H-TS-001 through Promise .then(val => db.query(val)), got {:?}",
            ts_out.findings
        );

        // 3. Rust: iterator `.iter().for_each(|x| { Command::new(x).output(); })` callback sink
        let mut rs_files = DetMap::new();
        rs_files.insert(
            RepoPath::new("src/iter.rs").unwrap(),
            r#"use std::process::Command;
fn handle(Query(items): Query<Vec<String>>) {
    items.iter().for_each(|x| {
        Command::new("sh").arg("-c").arg(x).output();
    });
}
"#
            .into(),
        );
        let rs_out = scan_workspace_in_memory(&rs_files, &pack, &cfg);
        assert!(
            rs_out
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-RUST-002"),
            "expected H-RUST-002 through Rust .iter().for_each closure, got {:?}",
            rs_out.findings
        );
    }

    #[test]
    fn adr015_p2_structural_interfaces_receiver_types_4way_propagators_and_scalars() {
        let mut pack = CompiledRulePack::embedded_default();
        // Add custom in-place validator & receiver-hardening sanitizer models to verify P2 model primitives.
        let go_models = pack
            .taint_models
            .by_language
            .entry(fouine_ir::LanguageId::Go)
            .or_default();
        go_models.sanitizers.push(fouine_ir::SanitizerModel {
            model_id: fouine_core::SanitizerModelId(0),
            sanitizer_bits: 1u64 << 0,
            call_equals: vec!["validateSqlInPlace".into()],
            in_place_arg: Some(0),
            ..Default::default()
        });
        go_models.sanitizers.push(fouine_ir::SanitizerModel {
            model_id: fouine_core::SanitizerModelId(0),
            sanitizer_bits: 1u64 << 0,
            method_names: vec!["HardenReceiver".into()],
            sanitize_on_receiver: true,
            ..Default::default()
        });
        go_models.invalidate_index();

        let cfg = ScanConfig::default();

        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("srv/types.go").unwrap(),
            r#"package srv

import "database/sql"

type CacheStore struct{}

func (c *CacheStore) Query(k string) string {
    return k
}

type Server struct {
    db    *sql.DB
    cache *CacheStore
}

type UserStore interface {
    FindByFilter(filter string)
}

type SqlUserStore struct {
    db *sql.DB
}

func (u *SqlUserStore) FindByFilter(filter string) {
    u.db.Query("SELECT * FROM users WHERE f = '" + filter + "'")
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("srv/handlers.go").unwrap(),
            r#"package srv

import (
    "bytes"
    "database/sql"
    "encoding/json"
    "net/http"
    myexec "os/exec"
)

func (s *Server) CrossFileReceiverFilter(r *http.Request) {
    q := r.FormValue("q")
    s.cache.Query(q)
    s.db.Query("SELECT * FROM t WHERE q = '" + q + "'")
}

func InterfaceDispatch(store UserStore, anyVal any, r *http.Request) {
    q := r.FormValue("q")
    store.FindByFilter(q)
    _ = anyVal
}

func AliasedImportAndFourWayProp(db *sql.DB, r *http.Request) {
    raw := r.FormValue("raw")
    var dst string
    json.Unmarshal(raw, &dst)
    myexec.Command("sh", "-c", dst).Run()

    var buf bytes.Buffer
    buf.WriteString(raw)
    db.Query(buf.String())
}

func InPlaceSanitizerAndScalar(db *sql.DB, r *http.Request, count int64, err error) {
    x := r.FormValue("x")
    validateSqlInPlace(x)
    db.Query("SELECT * FROM t WHERE x = '" + x + "'")

    db.Query("SELECT * FROM t WHERE n = " + string(count))
    _ = err
}

func ErrorNotAutoSanitized(db *sql.DB, r *http.Request) {
    raw := r.FormValue("err")
    err := wrapErr(raw)
    db.Query("SELECT * FROM t WHERE e = '" + err + "'")
}

func wrapErr(msg string) error {
    return msg
}
"#
            .into(),
        );

        let out = scan_workspace_in_memory(&files, &pack, &cfg);
        let fg089_locs: Vec<(&str, u32)> = out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-GO-001")
            .map(|f| (f.path.as_str(), f.region.start_line))
            .collect();
        let fg078_locs: Vec<(&str, u32)> = out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == "H-GO-002")
            .map(|f| (f.path.as_str(), f.region.start_line))
            .collect();

        // Cross-file receiver_types: s.db.Query (line 14) fires; s.cache.Query (line 13) filtered out!
        assert!(
            fg089_locs.contains(&("srv/handlers.go", 14)),
            "expected H-GO-001 on s.db.Query (line 14), got {fg089_locs:?}"
        );
        assert!(
            !fg089_locs.contains(&("srv/handlers.go", 13)),
            "s.cache.Query (line 13) must be filtered out by cross-file *CacheStore receiver type: {fg089_locs:?}"
        );

        // Go implicit structural interface dispatch: UserStore.FindByFilter -> SqlUserStore.FindByFilter (types.go:25)!
        assert!(
            fg089_locs.contains(&("srv/types.go", 25)),
            "expected H-GO-001 via Go implicit structural interface UserStore -> SqlUserStore (types.go:25), got {fg089_locs:?}"
        );

        // Import alias `myexec.Command` + 4-way `json.Unmarshal(raw, &dst)` -> H-GO-002 at line 27!
        assert!(
            fg078_locs.contains(&("srv/handlers.go", 27)),
            "expected H-GO-002 via import alias + json.Unmarshal 4-way propagator (line 27), got {fg078_locs:?}"
        );

        // 4-way `buf.WriteString(raw)` (`Arg -> Recv`) -> H-GO-001 at line 31!
        assert!(
            fg089_locs.contains(&("srv/handlers.go", 31)),
            "expected H-GO-001 via buf.WriteString Arg->Recv propagator (line 31), got {fg089_locs:?}"
        );

        // In-place void validator `validateSqlInPlace(x)` (line 37) and scalar `int64` (line 39) stay clean!
        assert!(
            !fg089_locs.contains(&("srv/handlers.go", 37)),
            "validateSqlInPlace(x) must sanitize x in-place (line 37): {fg089_locs:?}"
        );
        assert!(
            !fg089_locs.contains(&("srv/handlers.go", 39)),
            "strict non-carrier scalar int64 must not trigger SQLi (line 39): {fg089_locs:?}"
        );

        // `error` return type must NEVER be auto-sanitized (line 46 fires)!
        assert!(
            fg089_locs.contains(&("srv/handlers.go", 46)),
            "`error` must NOT be auto-sanitized (line 46): {fg089_locs:?}"
        );
    }

    #[test]
    fn warm_unit_cache_refreshes_suppressions_across_pack_overlays_and_exclude_rule() {
        let base = CompiledRulePack::embedded_default();
        let cas_dir = std::env::temp_dir().join(format!(
            "fouine-warm-suppressions-overlay-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&cas_dir);
        let cfg = ScanConfig {
            cache_dir: Some(cas_dir.clone()),
            ..Default::default()
        };

        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("app.go").unwrap(),
            r#"package main
import "crypto/tls"
func f() *tls.Config {
    // #nosec acme/custom-cst -- reviewed custom rule
    badCall()
    // #nosec H-GO-008 -- local dev only
    return &tls.Config{InsecureSkipVerify: true}
}
"#
            .into(),
        );

        // 1. Cold scan without `acme/custom-cst` loaded -> emits `H-META-001` for `acme/custom-cst`.
        let out1 = scan_workspace_in_memory(&files, &base, &cfg);
        assert!(
            out1.findings.iter().any(
                |f| f.rule_id.as_str() == "H-META-001" && f.message.contains("acme/custom-cst")
            ),
            "expected H-META-001 before overlay loaded: {:?}",
            out1.findings
        );

        // 2. Overlay custom CST rule (keeps `taint_model_pack_digest` unchanged -> Stage 1 CAS hit)
        //    and confirm `H-META-001` disappears and `acme/custom-cst` is suppressed cleanly!
        let custom_yaml = r#"rules:
  - id: custom-cst
    languages: [go]
    severity: WARNING
    message: Custom dangerous call
    metadata: { cwe: CWE-78 }
    pattern: badCall()
"#;
        let overlay = CompiledRulePack::compile_yaml_documents_with_options(
            &[("acme.yaml", custom_yaml)],
            Some("acme"),
            false,
        )
        .unwrap();
        let merged = base.merge_rules(&overlay);
        let out2 = scan_workspace_in_memory(&files, &merged, &cfg);
        assert_eq!(out2.cached_units, 1, "must hit cached Stage-1 UnitFacts");
        assert!(
            !out2
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-META-001"),
            "overlay known ID must refresh stale cached H-META-001: {:?}",
            out2.findings
        );
        let custom_hit = out2
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == "acme/custom-cst")
            .expect("custom-cst finding");
        assert!(custom_hit.suppression.is_some());

        // 3. Excluding an active rule (`H-GO-008`) must NOT trigger false `H-META-001` on `#nosec H-GO-008`.
        let excluded_pack =
            merged.exclude_rules(&fouine_core::DetSet::from(["H-GO-008".to_string()]));
        let out3 = scan_workspace_in_memory(&files, &excluded_pack, &cfg);
        assert!(
            !out3
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-META-001"),
            "excluded H-GO-008 must remain valid in known rule IDs: {:?}",
            out3.findings
        );
        assert!(
            !out3
                .findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-GO-008"),
            "H-GO-008 should not run when excluded"
        );

        let _ = fs::remove_dir_all(&cas_dir);
    }

    #[test]
    fn adr007_opengrep_yaml_parity_and_cst_fast_path() {
        let bad_cmp_yaml = r#"
rules:
  - id: bad-cmp
    languages: [go]
    severity: WARNING
    message: Invalid comparison must fail closed
    metadata: { cwe: CWE-732 }
    patterns:
      - pattern: os.Chmod($F, $PERM)
      - metavariable-comparison:
          comparison: $PERM > not_a_number
"#;
        assert!(
            CompiledRulePack::compile_yaml_documents_with_options(
                &[("bad.yaml", bad_cmp_yaml)],
                Some("custom"),
                false
            )
            .is_err(),
            "unparseable metavariable-comparison must fail closed at compile time"
        );

        let parity_yaml = r#"
rules:
  - id: octal-perm
    languages: [go]
    severity: WARNING
    message: World-readable permission
    metadata: { cwe: CWE-732 }
    paths:
      exclude:
        - "*_test.go"
    patterns:
      - pattern: os.OpenFile($P, $FL, $PERM)
      - metavariable-comparison:
          metavariable: $PERM
          comparison: $PERM > 0o600
          base: 8
      - focus-metavariable:
          - $PERM
  - id: grouped-sha1
    languages: [go]
    severity: WARNING
    message: Weak SHA1 hash
    metadata: { cwe: CWE-328 }
    patterns:
      - pattern-inside: |
          import "crypto/sha1"
          ...
      - pattern: sha1.New()
  - id: shell-exec-regex
    languages: [go]
    severity: ERROR
    message: Shell execution
    metadata: { cwe: CWE-78 }
    pattern-either:
      - patterns:
          - pattern: exec.Command("=~/(sh|bash|zsh)/", ...)
  - id: missing-tls-minversion
    languages: [go]
    severity: WARNING
    message: Missing TLS MinVersion
    metadata: { cwe: CWE-327 }
    patterns:
      - pattern: "tls.Config{...}"
      - pattern-not: "tls.Config{..., MinVersion: ..., ...}"
  - id: direct-responsewriter-write
    languages: [go]
    severity: WARNING
    message: Direct ResponseWriter.Write
    metadata: { cwe: CWE-79 }
    patterns:
      - pattern-inside: |
          func $HANDLER(..., $WRITER http.ResponseWriter, ...) {
            ...
          }
      - pattern: $WRITER.Write(...)
  - id: fallback-dynamic-taint
    languages: [go]
    mode: taint
    severity: ERROR
    message: Custom dynamic taint
    metadata: { cwe: CWE-78 }
    pattern-sources:
      - pattern: r.URL.RawQuery
    pattern-sinks:
      - pattern: customDangerousSink(...)
"#;
        let pack = CompiledRulePack::compile_yaml_documents_with_options(
            &[("parity.yaml", parity_yaml)],
            Some("custom"),
            false,
        )
        .expect("parity YAML compiles");

        assert!(
            pack.taint_specs.is_empty(),
            "dynamic_taint fallback rule must not emit orphan cross-file TaintRuleSpec"
        );
        assert!(
            !pack.needs_cst_parse(
                fouine_ir::LanguageId::Go,
                "package clean\nfunc add(a, b int) int { return a + b }\n",
                false
            ),
            "Aho-Corasick prefilter must skip clean files even when mode: taint fallback rules exist"
        );

        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("srv/handler.go").unwrap(),
            r#"package srv

import (
    "crypto/sha1"
    "crypto/tls"
    "net/http"
    "os"
    "os/exec"
)

func (s *Server) Serve(w http.ResponseWriter, r *http.Request) (int, error) {
    _, _ = os.OpenFile("/tmp/safe", os.O_CREATE, 0600)
    _, _ = os.OpenFile("/tmp/wide", os.O_CREATE, 0644)
    _ = sha1.New()
    _ = &tls.Config{MinVersion: tls.VersionTLS12}
    _ = &tls.Config{InsecureSkipVerify: false}
    _ = exec.Command("bash", "-c", "id")
    tainted := r.URL.RawQuery
    customDangerousSink(tainted)
    return w.Write([]byte("ok"))
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("srv/handler_test.go").unwrap(),
            r#"package srv
import "os"
func helper() {
    _, _ = os.OpenFile("/tmp/test", os.O_CREATE, 0666)
}
"#
            .into(),
        );

        let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
        let mut got: Vec<(&str, &str, u32)> = out
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str(), f.region.start_line))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("custom/direct-responsewriter-write", "srv/handler.go", 20),
                ("custom/fallback-dynamic-taint", "srv/handler.go", 19),
                ("custom/grouped-sha1", "srv/handler.go", 14),
                ("custom/missing-tls-minversion", "srv/handler.go", 16),
                ("custom/octal-perm", "srv/handler.go", 13),
                ("custom/shell-exec-regex", "srv/handler.go", 17),
            ]
        );
    }

    #[test]
    fn phase2_opengrep_go_and_java_parity() {
        let yaml = r#"
rules:
  - id: go-query-concat
    languages: [go]
    severity: ERROR
    message: SQL concat
    metadata: { cwe: CWE-89 }
    pattern: $DB.QueryRowContext($CTX, $X + ...)
  - id: go-url-mutation
    languages: [go]
    severity: WARNING
    message: Shared URL mutation
    metadata: { cwe: CWE-20 }
    patterns:
      - pattern: $URL.Host = ...
      - pattern-not-inside: |
          $URL, $ERR := url.Parse(...)
          ...
      - pattern-not-inside: |
          $URL := *...
          ...
  - id: go-cookie-httponly
    languages: [go]
    severity: WARNING
    message: Cookie missing HttpOnly
    metadata: { cwe: CWE-1004 }
    patterns:
      - pattern: http.SetCookie($W, &http.Cookie{...})
      - pattern-not-inside: 'http.Cookie{..., HttpOnly: true, ...}'
  - id: go-filemode-perm
    languages: [go]
    severity: WARNING
    message: Wide permission
    metadata: { cwe: CWE-276 }
    patterns:
      - pattern: os.Chmod($F, $MODE)
      - metavariable-comparison:
          metavariable: $MODE
          comparison: $MODE > 0o600
  - id: go-exec-lookpath
    languages: [go]
    severity: ERROR
    message: Dangerous exec
    metadata: { cwe: CWE-78 }
    patterns:
      - pattern: exec.Command($CMD, ...)
      - pattern-not-inside: |
          $CMD, $ERR := exec.LookPath("...")
          ...
  - id: java-cookie-httponly
    languages: [java]
    severity: WARNING
    message: Java Cookie missing HttpOnly
    metadata: { cwe: CWE-1004 }
    patterns:
      - pattern: new Cookie(...)
      - pattern-not-inside: |
          $COOKIE = new Cookie(...);
          ...
          $COOKIE.setHttpOnly(true);
  - id: java-response-cookie-builder
    languages: [java]
    severity: WARNING
    message: ResponseCookie missing HttpOnly
    metadata: { cwe: CWE-1004 }
    patterns:
      - pattern: $RESP.addCookie($COOKIE)
      - pattern-not-inside: |
          $COOKIE = ResponseCookie.from(...). ...;
          ...
      - pattern-not-inside: |
          $COOKIE = new Cookie(...);
          ...
          $COOKIE.setHttpOnly(true);
          ...
  - id: java-script-eval-throws
    languages: [java]
    severity: ERROR
    message: Script engine eval
    metadata: { cwe: CWE-94 }
    pattern: |
      $RET eval(...) { ... }
  - id: java-request-mapping-class
    languages: [java]
    severity: WARNING
    message: Unrestricted mapping
    metadata: { cwe: CWE-352 }
    patterns:
      - pattern-inside: |
          class $C {
            ...
          }
      - pattern: |
          @RequestMapping $RET $M(...) { ... }
  - id: java-labelled-sqli
    languages: [java]
    mode: taint
    severity: ERROR
    message: Labelled SQLi
    metadata: { cwe: CWE-89 }
    pattern-sources:
      - label: USER_INPUT
        pattern: $REQ.getParameter(...)
      - label: CONCAT
        requires: USER_INPUT
        pattern: $A + $B
    pattern-sinks:
      - requires: CONCAT
        pattern: (java.sql.Statement $S).executeQuery(...)
  - id: java-xxe-factory-side-effect
    languages: [java]
    mode: taint
    severity: ERROR
    message: XXE factory without feature
    metadata: { cwe: CWE-611 }
    pattern-sources:
      - by-side-effect: true
        pattern: $F = SAXParserFactory.newInstance()
    pattern-sanitizers:
      - by-side-effect: true
        patterns:
          - pattern: $F.setFeature($FEAT, true)
          - metavariable-pattern:
              metavariable: $FEAT
              pattern: <... "=~/disallow-doctype-decl/" ...>
    pattern-sinks:
      - pattern: (SAXParserFactory $F).newSAXParser(...)
"#;
        let pack = CompiledRulePack::compile_yaml_documents_with_options(
            &[("p2.yaml", yaml)],
            Some("p2"),
            false,
        )
        .expect("phase2 parity YAML compiles");

        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("pkg/go_cases.go").unwrap(),
            r#"package pkg

import (
    "database/sql"
    "net/http"
    "net/url"
    "os"
    "os/exec"
)

func f(db *sql.DB, base *url.URL, w http.ResponseWriter, r *http.Request) {
    // 3-arg QueryRowContext must NOT match `$DB.QueryRowContext($CTX, $X + ...)`
    _ = db.QueryRowContext(r.Context(), "UPDATE t SET "+cols, id, repo)
    // 2-arg concat MUST match
    _ = db.QueryRowContext(r.Context(), "SELECT "+q)

    u, err := url.Parse("https://example.com")
    if err == nil {
        if r.TLS == nil {
            u.Host = "safe.example.com" // suppressed across else/if!
        } else {
            u.Host = "other.example.com" // suppressed across else!
        }
    }
    var target url.URL
    clone := r
    clone.URL, clone.Host = &target, target.Host // parallel tuple match!

    http.SetCookie(w, &http.Cookie{Name: "ok", HttpOnly: true}) // suppressed on self!
    http.SetCookie(w, &http.Cookie{Name: "bad"})                // flagged!

    _ = os.Chmod("/tmp/x", os.FileMode(0644)) // cast wrapper unwrapped -> flagged!

    if r.TLS != nil {
        bin, err := exec.LookPath("git")
        if err == nil {
            _ = exec.Command(bin, "status") // suppressed inside nested block!
        }
    }
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("pkg/DemoController.java").unwrap(),
            r#"package pkg;

import java.sql.*;
import javax.xml.parsers.SAXParserFactory;

public class DemoController extends BaseController implements java.io.Serializable {
    @Override
    public Object eval(String s) throws Exception {
        return s;
    }

    @RequestMapping("/err")
    public String errPage() {
        return "err";
    }

    public void cookies(javax.servlet.http.HttpServletResponse resp) throws Exception {
        Cookie safeCookie = new Cookie("a", "b");
        safeCookie.setSecure(true);
        safeCookie.setHttpOnly(true);
        resp.addCookie(safeCookie);

        ResponseCookie secRc = ResponseCookie.from("sec", "v").httpOnly(true);
        resp.addCookie(secRc); // suppressed by ResponseCookie.from(...). ...
        resp.addCookie(new Cookie("bad", "v")); // flagged!

        String p = req.getParameter("q");
        String benign = "a" + "b";
        Statement st = conn.createStatement();
        st.executeQuery(benign); // requires CONCAT -> NOT tainted!
        String bad = "SELECT " + p;
        st.executeQuery(bad);    // CONCAT from USER_INPUT -> flagged!

        SAXParserFactory safeSpf =
            SAXParserFactory.newInstance();
        safeSpf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        safeSpf.newSAXParser(); // sanitized by side-effect!

        SAXParserFactory badSpf = SAXParserFactory.newInstance();
        badSpf.newSAXParser();  // unsanitized -> flagged!
    }
}
"#
            .into(),
        );

        let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
        let mut got: Vec<(&str, &str, u32)> = out
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str(), f.region.start_line))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("p2/go-cookie-httponly", "pkg/go_cases.go", 30),
                ("p2/go-filemode-perm", "pkg/go_cases.go", 32),
                ("p2/go-query-concat", "pkg/go_cases.go", 15),
                ("p2/go-url-mutation", "pkg/go_cases.go", 27),
                ("p2/java-cookie-httponly", "pkg/DemoController.java", 25),
                ("p2/java-labelled-sqli", "pkg/DemoController.java", 32),
                (
                    "p2/java-request-mapping-class",
                    "pkg/DemoController.java",
                    12
                ),
                (
                    "p2/java-response-cookie-builder",
                    "pkg/DemoController.java",
                    25
                ),
                ("p2/java-script-eval-throws", "pkg/DemoController.java", 7),
                (
                    "p2/java-xxe-factory-side-effect",
                    "pkg/DemoController.java",
                    40
                ),
            ]
        );
    }

    #[test]
    fn phase4_opengrep_remaining_parity() {
        let yaml = r#"
rules:
  - id: go-syscall-exec-anchored
    languages: [go]
    severity: ERROR
    message: Syscall exec
    metadata: { cwe: CWE-78 }
    patterns:
      - pattern: syscall.$FUNC(...)
      - metavariable-regex:
          metavariable: $FUNC
          regex: (Exec|ForkExec)
  - id: go-exec-nonconst
    languages: [go]
    severity: ERROR
    message: Exec command
    metadata: { cwe: CWE-78 }
    patterns:
      - pattern: exec.Command($CMD, ...)
      - pattern-not: exec.Command("...", ...)
  - id: go-multiline-sql
    languages: [go]
    severity: ERROR
    message: SQL concat
    metadata: { cwe: CWE-89 }
    patterns:
      - pattern: $QUERY = $X + ...
      - pattern-not-inside: |
          $VAR = "..." + "..."
          ...
          $OBJ.QueryRowContext($CTX, $VAR, ...)
      - pattern-inside: |
          func $FUNC(...) {
            ...
            $OBJ.QueryRowContext($CTX, $QUERY, ...)
            ...
          }
  - id: java-seam-log
    languages: [java]
    severity: ERROR
    message: Seam log
    metadata: { cwe: CWE-95 }
    patterns:
      - pattern: $LOG.$INFO($X + $Y, ...)
      - pattern-either:
          - pattern-inside: |
              import org.jboss.seam.log.Log;
              ...
          - pattern-inside: |
              org.jboss.seam.log.Log $LOG = ...;
              ...
      - metavariable-regex:
          metavariable: $INFO
          regex: (debug|info|warn|error)
  - id: java-this-jdbc
    languages: [java]
    mode: taint
    severity: WARNING
    message: SQLi via this.jdbcTemplate
    metadata: { cwe: CWE-89 }
    pattern-sources:
      - patterns:
          - pattern: $ARG
          - pattern-inside: |
              public $T $M(..., String $ARG, ...) { ... }
    pattern-sinks:
      - patterns:
          - focus-metavariable: $A
          - pattern: (JdbcTemplate $T).$M($A, ...)
  - id: java-script-eval
    languages: [java]
    severity: WARNING
    message: ScriptEngine eval
    metadata: { cwe: CWE-94 }
    patterns:
      - pattern-either:
          - pattern-inside: |
              class $CLASS {
                ...
                ScriptEngine $SE;
                ...
              }
          - pattern-inside: |
              $X $METHOD(...) {
                ...
                ScriptEngine $SE = ...;
                ...
              }
      - pattern: |
          $X $METHOD(...) {
            ...
            $SE.eval(...);
            ...
          }
  - id: java-url-rewrite
    languages: [java]
    severity: WARNING
    message: URL rewriting
    metadata: { cwe: CWE-200 }
    pattern: |
      $X $METHOD(...) {
        ...
        HttpServletResponse $RES = ...;
        ...
        $RES.encodeURL(...);
        ...
      }
  - id: java-method-scoped-taint
    languages: [java]
    mode: taint
    severity: ERROR
    message: Per-method SQLi without log back-taint
    metadata: { cwe: CWE-89 }
    pattern-sources:
      - patterns:
          - pattern: (String $INPUT)
          - focus-metavariable: $INPUT
        label: INPUT
      - patterns:
          - pattern: $X + $INPUT
        label: CONCAT
        requires: INPUT
    pattern-sinks:
      - patterns:
          - pattern: (Statement $S).execute($Q)
        requires: CONCAT
  - id: java-spel-accessor
    languages: [java]
    severity: WARNING
    message: SpEL injection
    metadata: { cwe: CWE-94 }
    patterns:
      - pattern-inside: |
          class $CLASS {
            ...
            SpelExpressionParser $PARSER;
            ...
          }
      - pattern: |
          $X $METHOD(...) {
            ...
            $PARSER.parseExpression(...);
            ...
          }
  - id: java-xxe-isolation
    languages: [java]
    mode: taint
    severity: ERROR
    message: XXE missing disallow-doctype
    metadata: { cwe: CWE-611 }
    pattern-sources:
      - by-side-effect: true
        pattern: $FACTORY = DocumentBuilderFactory.newInstance();
    pattern-sinks:
      - pattern: $FACTORY.newDocumentBuilder();
"#;
        let pack = CompiledRulePack::compile_yaml_documents_with_options(
            &[("p4.yaml", yaml)],
            Some("p4"),
            false,
        )
        .expect("phase4 YAML compiles");

        let mut files = DetMap::new();
        files.insert(
            RepoPath::new("pkg/go_p4.go").unwrap(),
            r#"package pkg

import (
    "context"
    "database/sql"
    "os/exec"
    "syscall"
)

func siblingLocalVar() {
    cmd := "echo"
    _ = cmd
}

func runParamCmd(cmd string) {
    syscall.CloseOnExec(3) // start-anchored regex must NOT match Exec
    _ = syscall.Exec("/bin/sh", nil, nil)
    _ = exec.Command(cmd, "arg") // param cmd must NOT be shadowed by siblingLocalVar
}

func bigSql(ctx context.Context, db *sql.DB, where string) {
    a := 1
    b := 2
    _ = a + b
    const constClause = "JOIN t"
    safeQ := "SELECT " + constClause
    _ = db.QueryRowContext(ctx, safeQ)
    badQ := "SELECT * FROM t " + constClause + " WHERE " + where
    _ = db.QueryRowContext(ctx, badQ)
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("pkg/CommonsLogOnly.java").unwrap(),
            r#"package pkg;

import org.apache.commons.logging.Log;
import org.springframework.jdbc.core.JdbcTemplate;
import java.sql.Statement;

public class CommonsLogOnly {
    private Log logger;
    private JdbcTemplate jdbcTemplate;
    private ScriptEngine engine;

    public void doLog(String a, String b) {
        logger.debug(a + b); // org.apache.commons.logging.Log must NOT match org.jboss.seam.log.Log
    }

    public void queryWithThis(String sql) {
        this.jdbcTemplate.query(sql); // matches (JdbcTemplate $T).$M($A, ...)
    }

    public Object evalDirect(String code) throws Exception {
        ScriptEngine local = getEngine();
        if (code != null) {
            return local.eval(code); // return keyword must not bind into $SE
        }
        return null;
    }

    protected void loadScripts(ScriptEngine engine) throws Exception {
        engine.eval("safe"); // param `engine` shadows class field `ScriptEngine engine`!
    }

    public void logOnly(Statement stmt, String sql) throws Exception {
        logger.debug("Executing SQL [" + sql + "]"); // must NOT back-taint `sql` with CONCAT!
        stmt.execute(sql);
    }

    public void urlConditional(boolean cond) {
        HttpServletResponse response = getResp();
        String out = (cond ? "a" : response.encodeURL("/x"));
    }
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("pkg/SpelAccessor.java").unwrap(),
            r#"package pkg;
public abstract class SpelAccessor {
    private final SpelExpressionParser parser;
    protected SpelExpressionParser getParser() {
        return this.parser;
    }
    protected Object parseExpr(String expression) {
        return getParser().parseExpression(expression);
    }
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("pkg/XxeIsolation.java").unwrap(),
            r#"package pkg;
import javax.xml.parsers.DocumentBuilderFactory;
public class XxeIsolation {
    protected DocumentBuilderFactory createFactory() {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        return factory;
    }
    protected void build(DocumentBuilderFactory factory) throws Exception {
        // must NOT inherit tainted `factory` from createFactory()
        factory.newDocumentBuilder();
    }
}
"#
            .into(),
        );

        let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
        let mut got: Vec<(&str, &str, u32)> = out
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str(), f.region.start_line))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("p4/go-exec-nonconst", "pkg/go_p4.go", 18),
                ("p4/go-multiline-sql", "pkg/go_p4.go", 28),
                ("p4/go-syscall-exec-anchored", "pkg/go_p4.go", 17),
                ("p4/java-script-eval", "pkg/CommonsLogOnly.java", 20),
                ("p4/java-this-jdbc", "pkg/CommonsLogOnly.java", 17),
                ("p4/java-url-rewrite", "pkg/CommonsLogOnly.java", 37),
            ]
        );
    }
}
