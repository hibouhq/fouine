use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use fouine_core::{CallableId, ContentDigest, DetMap, DetSet, RepoPath, normalize_newlines};
use fouine_iac::analyze_iac_workspace;
use fouine_ir::{CallableSummary, UnitFacts};
use fouine_rules::{CompiledRulePack, apply_repo_ignores};
use fouine_taint::{
    Finding, FindingSeverity, SymbolGraph, TaintSolveOutput, compute_scc_summary_key,
    condense_scc_dag, solve_scc, stitch_findings,
};
use fouine_worker::{is_supported_file, is_workspace_file_eligible, load_workspace_files_filtered};

use super::{
    LspRange, LspServerState, byte_col_to_utf16, dedup_findings, extract_unit_with_cst,
    frontend_for, is_iac_path, line_at_0based, span_to_lsp_range, unit_buf_digest,
};

pub const MAX_INTERACTIVE_CHANGED_FILES: usize = 200;
pub const MAX_BLOB_BYTES: usize = 8 * 1024 * 1024;
const MAX_DIFF_EDITS: usize = 1500;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangesParams {
    pub root: Option<String>,
    pub scope: Option<String>,
    pub paths: Option<Vec<String>>,
    pub base_ref: Option<String>,
    pub default_branch: Option<String>,
    pub include_unchanged_count: Option<bool>,
    pub all_files: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainSummary {
    pub domain: String,
    pub state: String,
    pub added: usize,
    pub fixed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeFinding {
    pub fingerprint: String,
    pub match_based_id: String,
    pub root: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub accepted: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub category: String,
    pub concern: fouine_taint::Concern,
    pub origin: String,
    pub provenance: String,
    pub rule: String,
    pub rule_id: String,
    pub scanner: String,
    pub path: String,
    pub uri: String,
    pub range: LspRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_range: Option<LspRange>,
    pub cwes: Vec<Value>,
    pub code_flow: Vec<Value>,
    pub web_url: String,
    pub delta: String,
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub blocking: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangesResult {
    pub root: String,
    pub scope: String,
    pub base_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    pub changed_files: usize,
    pub unstaged_files: usize,
    pub config_modified: bool,
    pub truncated: bool,
    pub stale: bool,
    pub domains: Vec<DomainSummary>,
    pub added: Vec<ChangeFinding>,
    pub fixed: Vec<ChangeFinding>,
    pub unverified: Vec<ChangeFinding>,
    pub unchanged_count: usize,
    pub error: String,
}

#[derive(Clone, Debug)]
struct ChangedEntry {
    old_path: Option<RepoPath>,
    new_path: Option<RepoPath>,
    status: char, // 'A' | 'M' | 'D' | 'R' | 'U' (untracked)
    #[allow(dead_code)]
    old_git_path: Option<String>,
    #[allow(dead_code)]
    new_git_path: Option<String>,
    base_spec: Option<String>,
    target_spec: Option<String>,
}

#[derive(Clone, Debug)]
struct GitContext {
    toplevel: PathBuf,
    prefix: String,
    head_commit: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffScope {
    Uncommitted,
    Staged,
    Branch,
}

impl DiffScope {
    fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw
            .unwrap_or("uncommitted")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "uncommitted" => Ok(Self::Uncommitted),
            "staged" => Ok(Self::Staged),
            "branch" => Ok(Self::Branch),
            other => Err(format!("unsupported diff scope `{other}`")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Uncommitted => "uncommitted",
            Self::Staged => "staged",
            Self::Branch => "branch",
        }
    }
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn is_safe_git_ref(r: &str) -> bool {
    !r.is_empty() && !r.starts_with('-') && !r.contains(['\0', '\n', '\r'])
}

fn read_bounded_utf8_normalized(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BLOB_BYTES as u64 {
        return None;
    }
    let raw = fs::read(path).ok()?;
    String::from_utf8(normalize_newlines(&raw)).ok()
}

/// Hardened local-only git execution matching `hibou/internal/gitexec`.
fn run_git(cwd: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let dev_null = null_device();
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_SYSTEM", dev_null)
        .env("GIT_CONFIG_GLOBAL", dev_null)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("LANG", "C")
        .arg("--no-optional-locks")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg(format!("core.hooksPath={dev_null}"))
        .arg("-c")
        .arg(format!("core.attributesFile={dev_null}"))
        .arg("-c")
        .arg("core.autocrlf=false")
        .arg("-c")
        .arg("core.sshCommand=false")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("credential.helper=")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("protocol.allow=never")
        .args(args);

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("failed to run git: {e}"))?;
    let out = if let Some(input) = stdin_bytes {
        let child_in = child.stdin.take();
        std::thread::scope(|s| -> Result<std::process::Output, String> {
            let writer = s.spawn(move || -> Result<(), String> {
                if let Some(mut stdin) = child_in {
                    stdin
                        .write_all(input)
                        .map_err(|e| format!("failed to write git stdin: {e}"))?;
                }
                Ok(())
            });
            let res = child
                .wait_with_output()
                .map_err(|e| format!("git wait failed: {e}"))?;
            writer
                .join()
                .unwrap_or_else(|_| Err("git stdin writer panicked".into()))?;
            Ok(res)
        })?
    } else {
        child
            .wait_with_output()
            .map_err(|e| format!("git wait failed: {e}"))?
    };
    if !out.status.success() {
        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err_msg.is_empty() {
            format!("git exited with status {}", out.status)
        } else {
            err_msg
        });
    }
    Ok(out.stdout)
}

fn run_git_text(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let raw = run_git(cwd, args, None)?;
    Ok(String::from_utf8_lossy(&raw).trim().to_string())
}

fn resolve_git_context(workspace_root: &Path) -> Result<GitContext, String> {
    let top_str = run_git_text(workspace_root, &["rev-parse", "--show-toplevel"])?;
    let toplevel = PathBuf::from(top_str);
    let prefix_raw = run_git_text(workspace_root, &["rev-parse", "--show-prefix"])
        .unwrap_or_default()
        .replace('\\', "/");
    let prefix = if prefix_raw.is_empty() || prefix_raw.ends_with('/') {
        prefix_raw
    } else {
        format!("{prefix_raw}/")
    };
    let head_commit = run_git_text(workspace_root, &["rev-parse", "--verify", "HEAD"]).ok();
    Ok(GitContext {
        toplevel,
        prefix,
        head_commit,
    })
}

fn git_path_to_repo_path(prefix: &str, git_path: &str) -> Option<RepoPath> {
    let normalized = git_path.replace('\\', "/");
    let rel = if prefix.is_empty() {
        normalized.as_str()
    } else {
        normalized.strip_prefix(prefix)?
    };
    let trimmed = rel.trim_start_matches("./");
    if trimmed.is_empty() {
        return None;
    }
    RepoPath::new(trimmed).ok()
}

fn repo_path_to_git_path(prefix: &str, rp: &RepoPath) -> String {
    if prefix.is_empty() {
        rp.as_str().to_string()
    } else {
        format!("{prefix}{}", rp.as_str())
    }
}

fn split_nul(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

fn count_unstaged_status(ctx: &GitContext) -> usize {
    let mut args = vec!["status", "--porcelain=v1", "-z", "-unormal"];
    if !ctx.prefix.is_empty() {
        args.push("--");
        args.push(&ctx.prefix);
    }
    let Ok(raw) = run_git(&ctx.toplevel, &args, None) else {
        return 0;
    };
    let tokens = split_nul(&raw);
    let mut idx = 0usize;
    let mut count = 0usize;
    while idx < tokens.len() {
        let entry = &tokens[idx];
        idx += 1;
        if entry.len() < 4 {
            continue;
        }
        let x = entry.as_bytes()[0] as char;
        let y = entry.as_bytes()[1] as char;
        if matches!(x, 'R' | 'C') {
            idx += 1;
        }
        if y != ' ' || x == '?' {
            count += 1;
        }
    }
    count
}

fn discover_untracked_dir(
    workspace_root: &Path,
    rel_dir: &str,
    exclude_paths: &[String],
) -> Vec<RepoPath> {
    let trimmed = rel_dir.trim_end_matches('/');
    if !trimmed.is_empty() && workspace_root.join(trimmed).join(".git").exists() {
        return Vec::new();
    }
    let target = if trimmed.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(trimmed)
    };
    let Ok(files) = load_workspace_files_filtered(workspace_root, &[target], exclude_paths) else {
        return Vec::new();
    };
    files.into_keys().collect()
}

fn parse_status_entries(
    ctx: &GitContext,
    workspace_root: &Path,
    exclude_paths: &[String],
) -> Result<Vec<ChangedEntry>, String> {
    let mut args = vec!["status", "--porcelain=v1", "-z", "-unormal"];
    if !ctx.prefix.is_empty() {
        args.push("--");
        args.push(&ctx.prefix);
    }
    let raw = run_git(&ctx.toplevel, &args, None)?;
    let tokens = split_nul(&raw);
    let mut entries = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let rec = &tokens[idx];
        idx += 1;
        if rec.len() < 4 {
            continue;
        }
        let x = rec.as_bytes()[0] as char;
        let y = rec.as_bytes()[1] as char;
        let path_part = &rec[3..];
        if x == '?' && y == '?' {
            if path_part.ends_with('/') {
                if let Some(rel_dir) = path_part
                    .replace('\\', "/")
                    .strip_prefix(&ctx.prefix)
                    .map(str::to_string)
                {
                    for rp in discover_untracked_dir(workspace_root, &rel_dir, exclude_paths) {
                        let gp = repo_path_to_git_path(&ctx.prefix, &rp);
                        entries.push(ChangedEntry {
                            old_path: None,
                            new_path: Some(rp),
                            status: 'U',
                            old_git_path: None,
                            new_git_path: Some(gp),
                            base_spec: None,
                            target_spec: None,
                        });
                    }
                }
            } else if let Some(rp) = git_path_to_repo_path(&ctx.prefix, path_part) {
                entries.push(ChangedEntry {
                    old_path: None,
                    new_path: Some(rp),
                    status: 'U',
                    old_git_path: None,
                    new_git_path: Some(path_part.to_string()),
                    base_spec: None,
                    target_spec: None,
                });
            }
            continue;
        }

        if matches!(x, 'R' | 'C') {
            let old_part = tokens.get(idx).cloned().unwrap_or_default();
            idx += 1;
            let new_rp = git_path_to_repo_path(&ctx.prefix, path_part);
            let old_rp = git_path_to_repo_path(&ctx.prefix, &old_part);
            if new_rp.is_none() && old_rp.is_none() {
                continue;
            }
            let base_spec = ctx.head_commit.as_ref().map(|h| format!("{h}:{old_part}"));
            entries.push(ChangedEntry {
                old_path: old_rp,
                new_path: new_rp,
                status: if y == 'D' { 'D' } else { 'R' },
                old_git_path: Some(old_part),
                new_git_path: Some(path_part.to_string()),
                base_spec,
                target_spec: None,
            });
            continue;
        }

        let Some(rp) = git_path_to_repo_path(&ctx.prefix, path_part) else {
            continue;
        };
        if x == 'D' || y == 'D' {
            let base_spec = ctx
                .head_commit
                .as_ref()
                .filter(|_| x != 'A')
                .map(|h| format!("{h}:{path_part}"));
            entries.push(ChangedEntry {
                old_path: Some(rp),
                new_path: None,
                status: 'D',
                old_git_path: Some(path_part.to_string()),
                new_git_path: None,
                base_spec,
                target_spec: None,
            });
        } else if x == 'A' {
            entries.push(ChangedEntry {
                old_path: None,
                new_path: Some(rp),
                status: 'A',
                old_git_path: None,
                new_git_path: Some(path_part.to_string()),
                base_spec: None,
                target_spec: None,
            });
        } else {
            let base_spec = ctx.head_commit.as_ref().map(|h| format!("{h}:{path_part}"));
            entries.push(ChangedEntry {
                old_path: Some(rp.clone()),
                new_path: Some(rp),
                status: 'M',
                old_git_path: Some(path_part.to_string()),
                new_git_path: Some(path_part.to_string()),
                base_spec,
                target_spec: None,
            });
        }
    }
    Ok(entries)
}

fn parse_diff_name_status(
    ctx: &GitContext,
    raw: &[u8],
    base_rev: Option<&str>,
    target_is_index: bool,
) -> Vec<ChangedEntry> {
    let tokens = split_nul(raw);
    let mut entries = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let code = &tokens[idx];
        idx += 1;
        let kind = code.chars().next().unwrap_or('M');
        if matches!(kind, 'R' | 'C') {
            let old_git = tokens.get(idx).cloned().unwrap_or_default();
            let new_git = tokens.get(idx + 1).cloned().unwrap_or_default();
            idx += 2;
            let old_rp = git_path_to_repo_path(&ctx.prefix, &old_git);
            let new_rp = git_path_to_repo_path(&ctx.prefix, &new_git);
            if old_rp.is_none() && new_rp.is_none() {
                continue;
            }
            entries.push(ChangedEntry {
                old_path: old_rp,
                new_path: new_rp,
                status: 'R',
                base_spec: base_rev.map(|r| format!("{r}:{old_git}")),
                target_spec: target_is_index.then(|| format!(":{new_git}")),
                old_git_path: Some(old_git),
                new_git_path: Some(new_git),
            });
        } else {
            let git_path = tokens.get(idx).cloned().unwrap_or_default();
            idx += 1;
            let Some(rp) = git_path_to_repo_path(&ctx.prefix, &git_path) else {
                continue;
            };
            match kind {
                'A' => entries.push(ChangedEntry {
                    old_path: None,
                    new_path: Some(rp),
                    status: 'A',
                    old_git_path: None,
                    new_git_path: Some(git_path.clone()),
                    base_spec: None,
                    target_spec: target_is_index.then(|| format!(":{git_path}")),
                }),
                'D' => entries.push(ChangedEntry {
                    old_path: Some(rp),
                    new_path: None,
                    status: 'D',
                    old_git_path: Some(git_path.clone()),
                    new_git_path: None,
                    base_spec: base_rev.map(|r| format!("{r}:{git_path}")),
                    target_spec: None,
                }),
                _ => entries.push(ChangedEntry {
                    old_path: Some(rp.clone()),
                    new_path: Some(rp),
                    status: 'M',
                    old_git_path: Some(git_path.clone()),
                    new_git_path: Some(git_path.clone()),
                    base_spec: base_rev.map(|r| format!("{r}:{git_path}")),
                    target_spec: target_is_index.then(|| format!(":{git_path}")),
                }),
            }
        }
    }
    entries
}

fn resolve_branch_base(
    ctx: &GitContext,
    default_branch: Option<&str>,
) -> Result<(String, String), String> {
    let head = ctx
        .head_commit
        .as_deref()
        .ok_or_else(|| "repository has no commits yet".to_string())?;
    let mut candidates: Vec<String> = Vec::new();
    if let Some(b) = default_branch.map(str::trim).filter(|s| !s.is_empty()) {
        if !is_safe_git_ref(b) {
            return Err(format!("invalid branch reference `{b}`"));
        }
        candidates.push(b.to_string());
        if !b.contains('/') {
            candidates.push(format!("origin/{b}"));
        }
    }
    if let Ok(sym) = run_git_text(
        &ctx.toplevel,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
    ) && !sym.is_empty()
    {
        candidates.push(sym);
    }
    for fallback in ["origin/main", "main", "origin/master", "master"] {
        candidates.push(fallback.to_string());
    }
    for cand in candidates {
        if !is_safe_git_ref(&cand) {
            continue;
        }
        if let Ok(mb) = run_git_text(&ctx.toplevel, &["merge-base", head, &cand])
            && !mb.is_empty()
        {
            return Ok((cand, mb));
        }
    }
    Err("could not resolve merge-base with default branch".to_string())
}

/// Streams git objects in two batched commands (`--batch-check` then `--batch`), skipping blobs > 8 MiB.
fn read_git_blobs_batch(
    toplevel: &Path,
    specs: &[String],
) -> Result<DetMap<String, (String, Vec<u8>)>, String> {
    if specs.is_empty() {
        return Ok(DetMap::new());
    }
    let unique: Vec<String> = specs
        .iter()
        .filter(|s| !s.is_empty() && !s.contains(['\0', '\n', '\r']))
        .cloned()
        .collect::<DetSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return Ok(DetMap::new());
    }
    let mut input = String::new();
    for spec in &unique {
        input.push_str(spec);
        input.push('\n');
    }

    let check_out = run_git(
        toplevel,
        &[
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        Some(input.as_bytes()),
    )?;
    let check_str = String::from_utf8_lossy(&check_out);
    let mut wanted: Vec<String> = Vec::new();
    for (spec, line) in unique.iter().zip(check_str.lines()) {
        if line.ends_with(" missing") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(_sha) = parts.next() else { continue };
        let Some(kind) = parts.next() else { continue };
        let Some(size_str) = parts.next() else {
            continue;
        };
        if kind == "blob"
            && let Ok(sz) = size_str.parse::<usize>()
            && sz <= MAX_BLOB_BYTES
        {
            wanted.push(spec.clone());
        }
    }
    if wanted.is_empty() {
        return Ok(DetMap::new());
    }

    let mut batch_in = String::new();
    for spec in &wanted {
        batch_in.push_str(spec);
        batch_in.push('\n');
    }
    let raw = run_git(
        toplevel,
        &["cat-file", "--batch"],
        Some(batch_in.as_bytes()),
    )?;
    let mut out = DetMap::new();
    let mut pos = 0usize;
    for spec in &wanted {
        let Some(nl_rel) = raw[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&raw[pos..pos + nl_rel]);
        pos += nl_rel + 1;
        if header.ends_with(" missing") {
            continue;
        }
        let mut parts = header.split_whitespace();
        let sha = parts.next().unwrap_or_default().to_string();
        let kind = parts.next().unwrap_or_default();
        let size = parts
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if pos + size > raw.len() {
            break;
        }
        if kind == "blob" {
            out.insert(spec.clone(), (sha, raw[pos..pos + size].to_vec()));
        }
        pos += size;
        if raw.get(pos) == Some(&b'\n') {
            pos += 1;
        }
    }
    Ok(out)
}

fn is_config_file(rp: &RepoPath) -> bool {
    let s = rp.as_str();
    let name = rp.file_name();
    matches!(name, ".hibou.yaml" | ".fouine.yaml" | ".fouineignore")
        || s == ".fouine"
        || s.starts_with(".fouine/")
}

fn is_manifest_or_lockfile(rp: &RepoPath) -> bool {
    matches!(
        rp.file_name(),
        "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "go.sum"
            | "Cargo.toml"
            | "Cargo.lock"
            | "pom.xml"
            | "Gemfile"
            | "Gemfile.lock"
            | "composer.json"
            | "composer.lock"
            | "pyproject.toml"
            | "poetry.lock"
            | "uv.lock"
    ) || rp.file_name().starts_with("requirements")
}

fn entry_primary_path(e: &ChangedEntry) -> Option<&RepoPath> {
    e.new_path.as_ref().or(e.old_path.as_ref())
}

fn matches_path_filter(e: &ChangedEntry, filter: &[String]) -> bool {
    if filter.is_empty() {
        return true;
    }
    let check_one = |rp: &RepoPath| {
        let s = rp.as_str();
        filter.iter().any(|f| {
            let norm = f.trim().trim_start_matches("./").replace('\\', "/");
            !norm.is_empty()
                && (s == norm
                    || s.starts_with(&format!("{}/", norm.trim_end_matches('/')))
                    || glob_match(&norm, s))
        })
    };
    e.new_path.as_ref().is_some_and(check_one) || e.old_path.as_ref().is_some_and(check_one)
}

fn glob_match(pat: &str, text: &str) -> bool {
    if let Some(prefix) = pat.strip_suffix("/**") {
        return text == prefix || text.starts_with(&format!("{prefix}/"));
    }
    if let Some(ext) = pat.strip_prefix("*.") {
        return text.ends_with(&format!(".{ext}"));
    }
    pat == text
}

fn prioritize_and_cap(
    mut entries: Vec<ChangedEntry>,
    open_buffers: &DetSet<RepoPath>,
    cap: Option<usize>,
) -> (Vec<ChangedEntry>, bool) {
    // Deduplicate by (old_path, new_path) while preserving richer status.
    let mut deduped: DetMap<(Option<RepoPath>, Option<RepoPath>), ChangedEntry> = DetMap::new();
    for e in entries.drain(..) {
        deduped
            .entry((e.old_path.clone(), e.new_path.clone()))
            .or_insert(e);
    }
    let mut list: Vec<ChangedEntry> = deduped.into_values().collect();
    list.sort_by(|a, b| {
        let pa = entry_primary_path(a);
        let pb = entry_primary_path(b);
        let rank = |rp: Option<&RepoPath>| -> u8 {
            match rp {
                Some(p) if is_manifest_or_lockfile(p) => 0,
                Some(p) if open_buffers.contains(p) => 1,
                _ => 2,
            }
        };
        rank(pa)
            .cmp(&rank(pb))
            .then_with(|| pa.map(RepoPath::as_str).cmp(&pb.map(RepoPath::as_str)))
    });
    if let Some(limit) = cap
        && list.len() > limit
    {
        list.truncate(limit);
        return (list, true);
    }
    (list, false)
}

fn split_lines_no_trailing(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    trimmed.split('\n').collect()
}

/// Bounded Myers line map (matching `internal/lsp/linemap.go`).
struct LineMap {
    new_line: Vec<isize>,
    inserted_after: Vec<bool>,
}

impl LineMap {
    fn from_texts(old_text: &str, new_text: &str) -> Self {
        let old = split_lines_no_trailing(old_text);
        let cur = split_lines_no_trailing(new_text);
        let mut new_line = vec![-1isize; old.len()];
        let mut inserted_after = vec![false; old.len()];

        let mut prefix = 0usize;
        while prefix < old.len() && prefix < cur.len() && old[prefix] == cur[prefix] {
            new_line[prefix] = prefix as isize;
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix < old.len() - prefix
            && suffix < cur.len() - prefix
            && old[old.len() - 1 - suffix] == cur[cur.len() - 1 - suffix]
        {
            new_line[old.len() - 1 - suffix] = (cur.len() - 1 - suffix) as isize;
            suffix += 1;
        }

        let a = &old[prefix..old.len() - suffix];
        let b = &cur[prefix..cur.len() - suffix];
        if let Some(pairs) = myers_matches(a, b) {
            for (oi, ni) in pairs {
                new_line[prefix + oi] = (prefix + ni) as isize;
            }
        }

        let mut prev: Option<(usize, isize)> = None;
        for (i, &j) in new_line.iter().enumerate() {
            if j < 0 {
                continue;
            }
            if let Some((pi, pj)) = prev
                && j - pj > 1
            {
                inserted_after[pi] = true;
            }
            prev = Some((i, j));
        }

        Self {
            new_line,
            inserted_after,
        }
    }

    fn map_range_0based(&self, start: usize, end: usize) -> (usize, usize, bool) {
        if self.new_line.is_empty() {
            return (start, end, false);
        }
        let last = self.new_line.len() - 1;
        let s = start.min(last);
        let e = end.clamp(s, last);
        let mut ns: Option<usize> = None;
        let mut ne = 0usize;
        let mut edited = false;
        for i in s..=e {
            let j = self.new_line[i];
            if j < 0 {
                edited = true;
                continue;
            }
            let ju = j as usize;
            if ns.is_none() {
                ns = Some(ju);
            }
            ne = ju;
            if i < e && self.inserted_after[i] {
                edited = true;
            }
        }
        if let Some(start_mapped) = ns {
            (start_mapped, ne, edited)
        } else {
            (s, e, true)
        }
    }
}

fn myers_matches(a: &[&str], b: &[&str]) -> Option<Vec<(usize, usize)>> {
    let n = a.len();
    let m = b.len();
    if n == 0 || m == 0 {
        return Some(Vec::new());
    }
    let max_d = (n + m).min(MAX_DIFF_EDITS);
    let offset = max_d + 1;
    let mut v = vec![0isize; 2 * max_d + 3];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut found: Option<usize> = None;
    for d in 0..=max_d {
        let mut snap = vec![0isize; 2 * d + 1];
        let di = d as isize;
        let mut k = -di;
        while k <= di {
            let idx = (offset as isize + k) as usize;
            let mut x = if k == -di || (k != di && v[idx - 1] < v[idx + 1]) {
                v[idx + 1]
            } else {
                v[idx - 1] + 1
            };
            let mut y = x - k;
            while (x as usize) < n && (y as usize) < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x as usize >= n && y as usize >= m {
                found = Some(d);
            }
            k += 2;
        }
        for k2 in -di..=di {
            let idx = (offset as isize + k2) as usize;
            snap[(k2 + di) as usize] = v[idx];
        }
        trace.push(snap);
        if found.is_some() {
            break;
        }
    }
    let d_found = found?;
    let mut pairs = Vec::new();
    let mut x = n as isize;
    let mut y = m as isize;
    for d in (1..=d_found).rev() {
        let prev_v = &trace[d - 1];
        let di = d as isize;
        let at = |k: isize| -> isize { prev_v[(k + di - 1) as usize] };
        let k = x - y;
        let prev_k = if k == -di || (k != di && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = at(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            pairs.push((x as usize, y as usize));
        }
        x = prev_x;
        y = prev_y;
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        pairs.push((x as usize, y as usize));
    }
    Some(pairs)
}

fn iac_module_root(p: &RepoPath, all_buffers: &DetMap<RepoPath, String>) -> String {
    let s = p.as_str();
    let mut cur = Path::new(s).parent();
    while let Some(dir) = cur {
        let d_str = dir.to_string_lossy().replace('\\', "/");
        for marker in ["Chart.yaml", "kustomization.yaml", "kustomization.yml"] {
            let cand = if d_str.is_empty() {
                marker.to_string()
            } else {
                format!("{d_str}/{marker}")
            };
            if let Ok(rp) = RepoPath::new(cand)
                && all_buffers.contains_key(&rp)
            {
                return d_str;
            }
        }
        if d_str.is_empty() {
            break;
        }
        cur = dir.parent();
    }
    Path::new(s)
        .parent()
        .map(|d| d.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

fn path_in_any_module(p: &RepoPath, roots: &[String]) -> bool {
    let s = p.as_str();
    roots.iter().any(|r| {
        if r.is_empty() {
            true
        } else {
            s == r || s.starts_with(&format!("{r}/"))
        }
    })
}

fn domain_order(category: &str) -> u8 {
    match category {
        "secret" | "secrets" => 0,
        "sast" | "code" => 1,
        "iac" => 2,
        "dependency" | "dependencies" => 3,
        "license" | "licenses" => 4,
        _ => 5,
    }
}

fn severity_str(sev: FindingSeverity) -> &'static str {
    match sev {
        FindingSeverity::Error => "high",
        FindingSeverity::Warning => "medium",
        FindingSeverity::Note => "low",
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

fn sort_change_findings(list: &mut [ChangeFinding]) {
    list.sort_by(|a, b| {
        (!a.blocking)
            .cmp(&(!b.blocking))
            .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
            .then_with(|| domain_order(&a.category).cmp(&domain_order(&b.category)))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.range.start.line.cmp(&b.range.start.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
}

fn finding_touches_changed(f: &Finding, changed_paths: &DetSet<RepoPath>) -> bool {
    changed_paths.contains(&f.path) || f.code_flow.iter().any(|h| changed_paths.contains(&h.path))
}

struct DeltaMeta<'a> {
    delta: &'a str,
    confidence: &'a str,
    resolution: Option<&'a str>,
    reason: Option<&'a str>,
    baseline_path: Option<&'a RepoPath>,
    baseline_range: Option<LspRange>,
}

fn to_change_finding(
    state: &LspServerState,
    buffers: &DetMap<RepoPath, String>,
    f: &Finding,
    meta: DeltaMeta<'_>,
) -> ChangeFinding {
    let category = state.rule_category(f).to_string();
    let sev = severity_str(f.severity).to_string();
    let blocking = category == "secret" || sev == "critical";
    let cwes: Vec<Value> = f
        .cwe_ids
        .iter()
        .map(|c| json!({ "id": c, "name": format!("CWE-{c}") }))
        .collect();
    let flow: Vec<Value> = f
        .code_flow
        .iter()
        .map(|hop| {
            let hop_uri = state.uri_for(&hop.path);
            let hop_col = buffers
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
    let range = span_to_lsp_range(buffers, &f.path, f.region);
    let status_str = if f.suppression.is_some() {
        "suppressed".to_string()
    } else {
        "detected".to_string()
    };
    ChangeFinding {
        fingerprint: f.match_based_id.clone(),
        match_based_id: f.match_based_id.clone(),
        root: state
            .disk_root
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| state.root_uri.clone()),
        title: f.message.clone(),
        severity: sev,
        status: status_str,
        accepted: false,
        concern: f.concern,
        kind: category.clone(),
        category,
        origin: "local".into(),
        provenance: "local".into(),
        rule: f.rule_id.as_str().to_string(),
        rule_id: f.rule_id.as_str().to_string(),
        scanner: "fouine".into(),
        path: f.path.as_str().to_string(),
        uri: state.uri_for(&f.path),
        range,
        baseline_path: meta.baseline_path.map(|p| p.as_str().to_string()),
        baseline_range: meta.baseline_range,
        cwes,
        code_flow: flow,
        web_url: String::new(),
        delta: meta.delta.to_string(),
        confidence: meta.confidence.to_string(),
        resolution: meta.resolution.map(str::to_string),
        reason: meta.reason.map(str::to_string),
        blocking,
    }
}

/// Evaluates findings over an arbitrary `overlay_buffers` snapshot without mutating `self.cached_summaries`
/// or `self.last_findings`, using `CallableSummary::semantic_digest()` early cutoff and scoped IaC.
fn evaluate_overlay_findings(
    state: &mut LspServerState,
    overlay_buffers: &DetMap<RepoPath, String>,
    changed_paths: &DetSet<RepoPath>,
    blob_shas: &DetMap<RepoPath, String>,
) -> Vec<Finding> {
    let any_code_changed = changed_paths.iter().any(|p| frontend_for(p).is_some());
    let any_iac_changed = changed_paths.iter().any(is_iac_path);

    let mut findings = if any_code_changed || any_iac_changed {
        let mut code_units: Vec<UnitFacts> = Vec::new();
        let mut misses: Vec<(RepoPath, String, Option<String>)> = Vec::new();

        for (p, src) in overlay_buffers {
            if frontend_for(p).is_none() {
                continue;
            }
            if !changed_paths.contains(p)
                && !blob_shas.contains_key(p)
                && let Some((_, facts)) = state.cached_units.get(p)
            {
                code_units.push(facts.clone());
                continue;
            }
            let buf_digest = unit_buf_digest(src, &state.pack);
            if let Some((cached_digest, facts)) = state.cached_units.get(p)
                && *cached_digest == buf_digest
            {
                code_units.push(facts.clone());
                continue;
            }
            if let Some(sha) = blob_shas.get(p)
                && let Some((pack_d, facts)) =
                    state.baseline_unit_cache.get(&(p.clone(), sha.clone()))
                && *pack_d == state.pack.rpack_digest
            {
                code_units.push(facts.clone());
                continue;
            }
            misses.push((p.clone(), src.clone(), blob_shas.get(p).cloned()));
        }

        if !misses.is_empty() {
            let extracted: Vec<(RepoPath, Option<String>, UnitFacts)> = misses
                .par_iter()
                .map(|(p, src, sha)| {
                    let d = unit_buf_digest(src, &state.pack);
                    let facts = extract_unit_with_cst(&state.pack, &state.config, p, src, d, None);
                    (p.clone(), sha.clone(), facts)
                })
                .collect();
            for (p, sha_opt, facts) in extracted {
                if let Some(sha) = sha_opt {
                    if state.baseline_unit_cache.len() >= 512 {
                        state.baseline_unit_cache.clear();
                    }
                    state
                        .baseline_unit_cache
                        .insert((p, sha), (state.pack.rpack_digest, facts.clone()));
                }
                code_units.push(facts);
            }
        }

        let mut units = code_units;
        if any_iac_changed {
            let roots: Vec<String> = changed_paths
                .iter()
                .filter(|p| is_iac_path(p))
                .map(|p| iac_module_root(p, overlay_buffers))
                .collect();
            let mut scoped_iac: DetMap<RepoPath, String> = DetMap::new();
            for (p, src) in overlay_buffers {
                if is_iac_path(p) && path_in_any_module(p, &roots) {
                    scoped_iac.insert(p.clone(), src.clone());
                }
            }
            if !scoped_iac.is_empty() {
                let known = state.pack.known_rule_ids();
                let mut iac_units =
                    analyze_iac_workspace(&scoped_iac, state.config.limits, Some(&known));
                state.pack.evaluate_iac_graph_rules(&mut iac_units);
                units.append(&mut iac_units);
            }
        }
        units.sort_by(|a, b| a.path.cmp(&b.path));

        let graph = SymbolGraph::build(&units, state.config.limits.max_dispatch_targets);
        let sccs = condense_scc_dag(&graph);

        // Scratch summary map seeded from live `cached_summaries` (read-only).
        let mut scratch_summaries: DetMap<CallableId, CallableSummary> = DetMap::new();
        for (&cid, summary) in &state.cached_summaries {
            if graph.callables.contains_key(&cid) {
                scratch_summaries.insert(cid, summary.clone());
            }
        }
        let empty_prev = DetMap::new();
        let mut skipped_files = Vec::new();
        for scc in &sccs {
            let scc_key = compute_scc_summary_key(
                state.pack.taint_model_pack_digest,
                scc,
                &graph,
                &scratch_summaries,
                &empty_prev,
            );
            let all_fresh = scc.members.iter().all(|cid| {
                state.cached_summary_keys.get(cid) == Some(&scc_key)
                    && scratch_summaries.contains_key(cid)
            });
            if all_fresh {
                continue;
            }
            let solved = solve_scc(
                scc,
                &graph,
                &scratch_summaries,
                state.config.limits,
                &mut skipped_files,
            );
            for (cid, sum) in solved {
                scratch_summaries.insert(cid, sum);
            }
        }
        let live_cids: DetSet<CallableId> = graph.callables.keys().copied().collect();
        scratch_summaries.retain(|cid, _| live_cids.contains(cid));
        let solved = TaintSolveOutput {
            summaries: scratch_summaries,
            summary_keys: DetMap::new(),
            stats: Default::default(),
            skipped_files,
        };

        let ast_meta = state.pack.ast_rule_meta();
        stitch_findings(
            &units,
            overlay_buffers,
            &graph,
            &solved,
            &state.pack.taint_specs,
            ast_meta,
        )
    } else {
        Vec::new()
    };

    // Secret scan only changed/baseline files touched by the diff, cached by `(path, blob_sha)` or `cached_secrets`.
    let mut secret_misses: Vec<(RepoPath, String, Option<String>)> = Vec::new();
    for p in changed_paths {
        let Some(src) = overlay_buffers.get(p) else {
            continue;
        };
        let digest = ContentDigest::hash(
            "fouine.lsp-secrets.v1",
            &[src.as_bytes(), state.pack.rpack_digest.as_bytes()],
        );
        if let Some((cd, found)) = state.cached_secrets.get(p)
            && *cd == digest
        {
            findings.extend(found.iter().cloned());
            continue;
        }
        if let Some(sha) = blob_shas.get(p)
            && let Some((pack_d, found)) =
                state.baseline_secret_cache.get(&(p.clone(), sha.clone()))
            && *pack_d == state.pack.rpack_digest
        {
            findings.extend(found.iter().cloned());
            continue;
        }
        secret_misses.push((p.clone(), src.clone(), blob_shas.get(p).cloned()));
    }
    if !secret_misses.is_empty() {
        let scanned: Vec<(RepoPath, Option<String>, Vec<Finding>)> = secret_misses
            .par_iter()
            .map(|(p, src, sha)| {
                let found = state.pack.scan_secrets_as_findings(p.as_str(), src);
                (p.clone(), sha.clone(), found)
            })
            .collect();
        for (p, sha_opt, found) in scanned {
            if let Some(sha) = sha_opt {
                if state.baseline_secret_cache.len() >= 512 {
                    state.baseline_secret_cache.clear();
                }
                state
                    .baseline_secret_cache
                    .insert((p, sha), (state.pack.rpack_digest, found.clone()));
            }
            findings.extend(found);
        }
    }

    dedup_findings(&mut findings);
    apply_repo_ignores(&mut findings, &state.config.ignores, None);
    findings
        .into_iter()
        .filter(|f| finding_touches_changed(f, changed_paths))
        .collect()
}

fn build_domain_summaries(
    added: &[ChangeFinding],
    fixed: &[ChangeFinding],
    unverified: &[ChangeFinding],
    stale: bool,
) -> Vec<DomainSummary> {
    let mut domains = Vec::new();
    for (domain, cat) in [("code", "sast"), ("iac", "iac"), ("secrets", "secret")] {
        let a = added.iter().filter(|f| f.category == cat).count();
        let fx = fixed.iter().filter(|f| f.category == cat).count();
        let uv = unverified.iter().filter(|f| f.category == cat).count();
        let state = if stale {
            "stale"
        } else if a > 0 {
            "added"
        } else if fx > 0 {
            "fixed"
        } else if uv > 0 {
            "unverified"
        } else {
            "clean"
        };
        domains.push(DomainSummary {
            domain: domain.to_string(),
            state: state.to_string(),
            added: a,
            fixed: fx,
            note: None,
        });
    }
    domains.push(DomainSummary {
        domain: "dependencies".into(),
        state: "not_evaluated".into(),
        added: 0,
        fixed: 0,
        note: Some("Evaluated in Connected Mode".into()),
    });
    domains.push(DomainSummary {
        domain: "licenses".into(),
        state: "not_evaluated".into(),
        added: 0,
        fixed: 0,
        note: None,
    });
    domains
}

pub fn compute_changes(state: &mut LspServerState, params: &ChangesParams) -> ChangesResult {
    let root_str = state
        .disk_root
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| state.root_uri.clone());
    let scope = match DiffScope::parse(params.scope.as_deref()) {
        Ok(s) => s,
        Err(err) => {
            return ChangesResult {
                root: root_str,
                scope: params.scope.clone().unwrap_or_else(|| "uncommitted".into()),
                base_ref: String::new(),
                base_commit: None,
                head_commit: None,
                changed_files: 0,
                unstaged_files: 0,
                config_modified: false,
                truncated: false,
                stale: false,
                domains: build_domain_summaries(&[], &[], &[], false),
                added: Vec::new(),
                fixed: Vec::new(),
                unverified: Vec::new(),
                unchanged_count: 0,
                error: err,
            };
        }
    };

    let Some(ws_root) = state.disk_root.clone() else {
        return ChangesResult {
            root: root_str,
            scope: scope.as_str().to_string(),
            base_ref: String::new(),
            base_commit: None,
            head_commit: None,
            changed_files: 0,
            unstaged_files: 0,
            config_modified: false,
            truncated: false,
            stale: false,
            domains: build_domain_summaries(&[], &[], &[], false),
            added: Vec::new(),
            fixed: Vec::new(),
            unverified: Vec::new(),
            unchanged_count: 0,
            error: "no workspace directory open".into(),
        };
    };

    let git_ctx = match resolve_git_context(&ws_root) {
        Ok(c) => c,
        Err(err) => {
            return ChangesResult {
                root: root_str,
                scope: scope.as_str().to_string(),
                base_ref: String::new(),
                base_commit: None,
                head_commit: None,
                changed_files: 0,
                unstaged_files: 0,
                config_modified: false,
                truncated: false,
                stale: false,
                domains: build_domain_summaries(&[], &[], &[], false),
                added: Vec::new(),
                fixed: Vec::new(),
                unverified: Vec::new(),
                unchanged_count: 0,
                error: err,
            };
        }
    };

    let mut unstaged_files = 0usize;
    let (base_ref, base_commit, mut discovered): (String, Option<String>, Vec<ChangedEntry>) =
        match scope {
            DiffScope::Uncommitted => {
                let entries =
                    match parse_status_entries(&git_ctx, &ws_root, &state.config.exclude_paths) {
                        Ok(e) => e,
                        Err(err) => {
                            return ChangesResult {
                                root: root_str,
                                scope: scope.as_str().to_string(),
                                base_ref: "HEAD".into(),
                                base_commit: git_ctx.head_commit.clone(),
                                head_commit: git_ctx.head_commit,
                                changed_files: 0,
                                unstaged_files: 0,
                                config_modified: false,
                                truncated: false,
                                stale: false,
                                domains: build_domain_summaries(&[], &[], &[], false),
                                added: Vec::new(),
                                fixed: Vec::new(),
                                unverified: Vec::new(),
                                unchanged_count: 0,
                                error: err,
                            };
                        }
                    };
                let br = if git_ctx.head_commit.is_some() {
                    "HEAD".to_string()
                } else {
                    "(initial)".to_string()
                };
                (br, git_ctx.head_commit.clone(), entries)
            }
            DiffScope::Staged => {
                unstaged_files = count_unstaged_status(&git_ctx);
                if let Some(ref head) = git_ctx.head_commit {
                    let mut args = vec!["diff", "--cached", "--name-status", "-M", "-z", head];
                    if !git_ctx.prefix.is_empty() {
                        args.push("--");
                        args.push(&git_ctx.prefix);
                    }
                    let raw = match run_git(&git_ctx.toplevel, &args, None) {
                        Ok(r) => r,
                        Err(err) => {
                            return ChangesResult {
                                root: root_str,
                                scope: scope.as_str().to_string(),
                                base_ref: "HEAD".into(),
                                base_commit: Some(head.clone()),
                                head_commit: Some(head.clone()),
                                changed_files: 0,
                                unstaged_files,
                                config_modified: false,
                                truncated: false,
                                stale: false,
                                domains: build_domain_summaries(&[], &[], &[], false),
                                added: Vec::new(),
                                fixed: Vec::new(),
                                unverified: Vec::new(),
                                unchanged_count: 0,
                                error: err,
                            };
                        }
                    };
                    let entries = parse_diff_name_status(&git_ctx, &raw, Some(head), true);
                    ("HEAD".to_string(), Some(head.clone()), entries)
                } else {
                    let mut args = vec!["ls-files", "--cached", "-z"];
                    if !git_ctx.prefix.is_empty() {
                        args.push("--");
                        args.push(&git_ctx.prefix);
                    }
                    let raw = run_git(&git_ctx.toplevel, &args, None).unwrap_or_default();
                    let entries = split_nul(&raw)
                        .into_iter()
                        .filter_map(|gp| {
                            let rp = git_path_to_repo_path(&git_ctx.prefix, &gp)?;
                            Some(ChangedEntry {
                                old_path: None,
                                new_path: Some(rp),
                                status: 'A',
                                old_git_path: None,
                                new_git_path: Some(gp.clone()),
                                base_spec: None,
                                target_spec: Some(format!(":{gp}")),
                            })
                        })
                        .collect();
                    ("(initial)".to_string(), None, entries)
                }
            }
            DiffScope::Branch => {
                let target_branch = params
                    .base_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or(params.default_branch.as_deref());
                let (branch_label, mb) = match resolve_branch_base(&git_ctx, target_branch) {
                    Ok(v) => v,
                    Err(err) => {
                        return ChangesResult {
                            root: root_str,
                            scope: scope.as_str().to_string(),
                            base_ref: String::new(),
                            base_commit: None,
                            head_commit: git_ctx.head_commit,
                            changed_files: 0,
                            unstaged_files: 0,
                            config_modified: false,
                            truncated: false,
                            stale: false,
                            domains: build_domain_summaries(&[], &[], &[], false),
                            added: Vec::new(),
                            fixed: Vec::new(),
                            unverified: Vec::new(),
                            unchanged_count: 0,
                            error: err,
                        };
                    }
                };
                let mut diff_args = vec!["diff", "--name-status", "-M", "-z", &mb];
                if !git_ctx.prefix.is_empty() {
                    diff_args.push("--");
                    diff_args.push(&git_ctx.prefix);
                }
                let raw = run_git(&git_ctx.toplevel, &diff_args, None).unwrap_or_default();
                let mut entries = parse_diff_name_status(&git_ctx, &raw, Some(&mb), false);
                if let Ok(wt) =
                    parse_status_entries(&git_ctx, &ws_root, &state.config.exclude_paths)
                {
                    for e in wt {
                        if e.status == 'U' {
                            entries.push(e);
                        }
                    }
                }
                (branch_label, Some(mb), entries)
            }
        };

    // Detect config changes across all discovered paths before file filtering.
    let config_modified = discovered.iter().any(|e| {
        e.new_path.as_ref().is_some_and(is_config_file)
            || e.old_path.as_ref().is_some_and(is_config_file)
    });

    if let Some(ref filter) = params.paths
        && !filter.is_empty()
    {
        discovered.retain(|e| matches_path_filter(e, filter));
    }

    // Also include open unsaved buffers that aren't already in git status when scope is Uncommitted/Branch.
    if scope != DiffScope::Staged {
        let already: DetSet<RepoPath> = discovered
            .iter()
            .filter_map(|e| e.new_path.clone())
            .collect();
        for rp in &state.open_buffers {
            if already.contains(rp) || !is_supported_file(rp) {
                continue;
            }
            if let Some(ref filter) = params.paths
                && !filter.is_empty()
            {
                let dummy = ChangedEntry {
                    old_path: Some(rp.clone()),
                    new_path: Some(rp.clone()),
                    status: 'M',
                    old_git_path: None,
                    new_git_path: None,
                    base_spec: None,
                    target_spec: None,
                };
                if !matches_path_filter(&dummy, filter) {
                    continue;
                }
            }
            let disk_text = read_bounded_utf8_normalized(&ws_root.join(rp.as_str()));
            if state.buffers.get(rp) != disk_text.as_ref() {
                let gp = repo_path_to_git_path(&git_ctx.prefix, rp);
                let base_spec = base_commit.as_ref().map(|c| format!("{c}:{gp}"));
                discovered.push(ChangedEntry {
                    old_path: Some(rp.clone()),
                    new_path: Some(rp.clone()),
                    status: 'M',
                    old_git_path: Some(gp.clone()),
                    new_git_path: Some(gp),
                    base_spec,
                    target_spec: None,
                });
            }
        }
    }

    let cap = if params.all_files.unwrap_or(false) {
        None
    } else {
        Some(MAX_INTERACTIVE_CHANGED_FILES)
    };
    let (entries, truncated) = prioritize_and_cap(discovered, &state.open_buffers, cap);
    let changed_files = entries.len();

    if entries.is_empty() {
        return ChangesResult {
            root: root_str,
            scope: scope.as_str().to_string(),
            base_ref,
            base_commit,
            head_commit: git_ctx.head_commit,
            changed_files: 0,
            unstaged_files,
            config_modified,
            truncated,
            stale: false,
            domains: build_domain_summaries(&[], &[], &[], false),
            added: Vec::new(),
            fixed: Vec::new(),
            unverified: Vec::new(),
            unchanged_count: 0,
            error: String::new(),
        };
    }

    // When config files (.fouineignore / .fouine.yaml) changed, discover any
    // baseline-tracked supported files that became excluded on disk so their
    // baseline findings can be fetched and classified as `unverified`.
    let mut newly_excluded_specs: DetMap<RepoPath, String> = DetMap::new();
    if config_modified && let Some(ref base_sha) = base_commit {
        let mut ls_args = vec!["ls-tree", "-r", "-z", "--name-only", base_sha];
        if !git_ctx.prefix.is_empty() {
            ls_args.push("--");
            ls_args.push(&git_ctx.prefix);
        }
        if let Ok(raw_tree) = run_git(&git_ctx.toplevel, &ls_args, None) {
            for gp in split_nul(&raw_tree) {
                if let Some(rp) = git_path_to_repo_path(&git_ctx.prefix, &gp)
                    && is_supported_file(&rp)
                    && !is_workspace_file_eligible(&ws_root, &rp, &state.config.exclude_paths)
                    && ws_root.join(rp.as_str()).is_file()
                {
                    newly_excluded_specs.insert(rp, format!("{base_sha}:{gp}"));
                    if newly_excluded_specs.len() >= MAX_INTERACTIVE_CHANGED_FILES {
                        break;
                    }
                }
            }
        }
    }

    // Lazy workspace index on cold CLI runs only when a code/IaC file changed (skip for 0-change or secret-only diffs).
    let needs_graph = entries.iter().any(|e| {
        e.new_path
            .as_ref()
            .is_some_and(|p| frontend_for(p).is_some() || is_iac_path(p))
            || e.old_path
                .as_ref()
                .is_some_and(|p| frontend_for(p).is_some() || is_iac_path(p))
    }) || newly_excluded_specs
        .keys()
        .any(|p| frontend_for(p).is_some() || is_iac_path(p));
    if needs_graph && state.buffers.is_empty() && state.state_label != "ready" {
        let _ = state.index_workspace_from_disk();
    }

    // Batch stream all baseline + staged index blobs needed.
    let mut specs: Vec<String> = Vec::new();
    for e in &entries {
        if let Some(ref s) = e.base_spec {
            specs.push(s.clone());
        }
        if let Some(ref s) = e.target_spec {
            specs.push(s.clone());
        }
    }
    for s in newly_excluded_specs.values() {
        specs.push(s.clone());
    }
    let blobs = read_git_blobs_batch(&git_ctx.toplevel, &specs).unwrap_or_default();

    let mut target_changed_paths: DetSet<RepoPath> = DetSet::new();
    let mut base_changed_paths: DetSet<RepoPath> = DetSet::new();
    for e in &entries {
        if let Some(ref np) = e.new_path {
            target_changed_paths.insert(np.clone());
        }
        if let Some(ref op) = e.old_path {
            base_changed_paths.insert(op.clone());
        }
    }

    let mut newly_excluded_paths: DetSet<RepoPath> = DetSet::new();
    for rp in newly_excluded_specs.keys() {
        newly_excluded_paths.insert(rp.clone());
        base_changed_paths.insert(rp.clone());
    }

    // Build target buffers & target findings.
    let mut target_buffers: DetMap<RepoPath, String> = state.buffers.clone();
    let mut target_blob_shas: DetMap<RepoPath, String> = DetMap::new();
    let mut target_findings: Vec<Finding> = if scope != DiffScope::Staged {
        // Ensure on-disk modified/untracked changed files are present in `target_buffers` if not already loaded.
        let mut refreshed_any = false;
        for e in &entries {
            if let Some(ref np) = e.new_path {
                if !state.open_buffers.contains(np)
                    && is_workspace_file_eligible(&ws_root, np, &state.config.exclude_paths)
                    && let Some(text) = read_bounded_utf8_normalized(&ws_root.join(np.as_str()))
                    && state.buffers.get(np).map(String::as_str) != Some(text.as_str())
                {
                    state.buffers.insert(np.clone(), text);
                    refreshed_any = true;
                }
            } else if let Some(ref op) = e.old_path
                && e.status == 'D'
                && state.buffers.remove(op).is_some()
            {
                refreshed_any = true;
            }
        }
        if !needs_graph && state.state_label != "ready" {
            target_buffers = state.buffers.clone();
            evaluate_overlay_findings(
                state,
                &target_buffers,
                &target_changed_paths,
                &target_blob_shas,
            )
        } else {
            if refreshed_any {
                let _ = state.evaluate_workspace_graph(false);
                target_buffers = state.buffers.clone();
            }
            state
                .last_findings
                .iter()
                .filter(|f| {
                    finding_touches_changed(f, &target_changed_paths)
                        && !newly_excluded_paths.contains(&f.path)
                })
                .cloned()
                .collect()
        }
    } else {
        for e in &entries {
            if let Some(ref op) = e.old_path
                && e.status == 'D'
            {
                target_buffers.remove(op);
            }
            if let (Some(np), Some(spec)) = (&e.new_path, &e.target_spec) {
                if let Some((sha, raw)) = blobs.get(spec)
                    && let Ok(text) = String::from_utf8(normalize_newlines(raw))
                {
                    target_blob_shas.insert(np.clone(), sha.clone());
                    target_buffers.insert(np.clone(), text);
                } else {
                    target_buffers.remove(np);
                }
            }
        }
        evaluate_overlay_findings(
            state,
            &target_buffers,
            &target_changed_paths,
            &target_blob_shas,
        )
    };

    // Build baseline overlay buffers & findings only when base blobs exist.
    let (base_buffers, base_findings) = if base_commit.is_some() && !base_changed_paths.is_empty() {
        let mut buf: DetMap<RepoPath, String> = target_buffers.clone();
        let mut blob_shas: DetMap<RepoPath, String> = DetMap::new();
        for e in &entries {
            if let Some(ref np) = e.new_path
                && matches!(e.status, 'A' | 'U' | 'R')
            {
                buf.remove(np);
            }
            if let (Some(op), Some(spec)) = (&e.old_path, &e.base_spec) {
                if let Some((sha, raw)) = blobs.get(spec)
                    && let Ok(text) = String::from_utf8(normalize_newlines(raw))
                {
                    blob_shas.insert(op.clone(), sha.clone());
                    buf.insert(op.clone(), text);
                } else {
                    buf.remove(op);
                }
            }
        }
        for (rp, spec) in &newly_excluded_specs {
            if let Some((sha, raw)) = blobs.get(spec)
                && let Ok(text) = String::from_utf8(normalize_newlines(raw))
            {
                blob_shas.insert(rp.clone(), sha.clone());
                buf.insert(rp.clone(), text);
            }
        }
        let found = evaluate_overlay_findings(state, &buf, &base_changed_paths, &blob_shas);
        (buf, found)
    } else {
        (DetMap::new(), Vec::new())
    };

    // Map old_path -> new_path for renames and precompute LineMaps per changed pair.
    let mut rename_map: DetMap<RepoPath, RepoPath> = DetMap::new();
    let mut line_maps: DetMap<RepoPath, LineMap> = DetMap::new();
    for e in &entries {
        if let (Some(op), Some(np)) = (&e.old_path, &e.new_path) {
            if op != np {
                rename_map.insert(op.clone(), np.clone());
            }
            if let (Some(bt), Some(tt)) = (base_buffers.get(op), target_buffers.get(np)) {
                line_maps.insert(np.clone(), LineMap::from_texts(bt, tt));
            }
        }
    }

    // Match baseline findings against target findings (1. identity/matchBasedId, 2. line-drift).
    let mut target_matched = vec![false; target_findings.len()];
    let mut base_matched = vec![false; base_findings.len()];
    let mut fixed: Vec<ChangeFinding> = Vec::new();
    let mut unverified: Vec<ChangeFinding> = Vec::new();
    let mut unchanged_count = 0usize;

    // Pass 1: exact `(rule_id, match_based_id)` (or mapped path + match_based_id) match.
    for (bi, bf) in base_findings.iter().enumerate() {
        if bf.suppression.is_some() {
            base_matched[bi] = true;
            continue;
        }
        let mapped_path = rename_map.get(&bf.path).unwrap_or(&bf.path);
        if let Some((ti, tf)) = target_findings.iter().enumerate().find(|(ti, tf)| {
            !target_matched[*ti]
                && tf.rule_id == bf.rule_id
                && (tf.match_based_id == bf.match_based_id
                    || (*mapped_path == tf.path && bf.path != tf.path && tf.message == bf.message))
        }) {
            base_matched[bi] = true;
            target_matched[ti] = true;
            if tf.suppression.is_some() {
                let base_r = span_to_lsp_range(&base_buffers, &bf.path, bf.region);
                fixed.push(to_change_finding(
                    state,
                    &target_buffers,
                    tf,
                    DeltaMeta {
                        delta: "fixed",
                        confidence: "verified_local",
                        resolution: Some("suppressed"),
                        reason: None,
                        baseline_path: Some(&bf.path),
                        baseline_range: Some(base_r),
                    },
                ));
            } else {
                unchanged_count += 1;
            }
        }
    }

    // Pass 2: line-drift cancellation when lines shifted above/around an existing finding without editing its range.
    for (bi, bf) in base_findings.iter().enumerate() {
        if base_matched[bi] {
            continue;
        }
        let mapped_path = rename_map.get(&bf.path).unwrap_or(&bf.path);
        let Some(lm) = line_maps.get(mapped_path) else {
            continue;
        };
        let bs = bf.region.start_line.saturating_sub(1) as usize;
        let be = bf.region.end_line.saturating_sub(1).max(bs as u32) as usize;
        let (ms, me, edited) = lm.map_range_0based(bs, be);
        if edited {
            continue;
        }
        if let Some((ti, tf)) = target_findings.iter().enumerate().find(|(ti, tf)| {
            if target_matched[*ti] || tf.rule_id != bf.rule_id || tf.path != *mapped_path {
                return false;
            }
            let ts = tf.region.start_line.saturating_sub(1) as usize;
            let te = tf.region.end_line.saturating_sub(1).max(ts as u32) as usize;
            ts <= me + 1 && te + 1 >= ms
        }) {
            base_matched[bi] = true;
            target_matched[ti] = true;
            if tf.suppression.is_some() {
                let base_r = span_to_lsp_range(&base_buffers, &bf.path, bf.region);
                fixed.push(to_change_finding(
                    state,
                    &target_buffers,
                    tf,
                    DeltaMeta {
                        delta: "fixed",
                        confidence: "verified_local",
                        resolution: Some("suppressed"),
                        reason: None,
                        baseline_path: Some(&bf.path),
                        baseline_range: Some(base_r),
                    },
                ));
            } else {
                unchanged_count += 1;
            }
        }
    }

    // Unmatched baseline findings -> fixed (or unverified if config-excluded or parse error).
    for (bi, bf) in base_findings.iter().enumerate() {
        if base_matched[bi] {
            continue;
        }
        let mapped_path = rename_map.get(&bf.path).unwrap_or(&bf.path);
        let base_r = span_to_lsp_range(&base_buffers, &bf.path, bf.region);
        let mut cf = to_change_finding(
            state,
            &base_buffers,
            bf,
            DeltaMeta {
                delta: "fixed",
                confidence: "verified_local",
                resolution: Some("removed"),
                reason: None,
                baseline_path: Some(&bf.path),
                baseline_range: Some(base_r.clone()),
            },
        );
        cf.path = mapped_path.as_str().to_string();
        cf.uri = state.uri_for(mapped_path);
        if target_buffers.contains_key(mapped_path) {
            // Keep target file anchor line via LineMap when file still exists.
            if let Some(lm) = line_maps.get(mapped_path) {
                let bs = bf.region.start_line.saturating_sub(1) as usize;
                let (ns, _, _) = lm.map_range_0based(bs, bs);
                cf.range.start.line = ns as u32;
                cf.range.end.line = ns as u32;
            }
        }
        if config_modified
            && (target_buffers.contains_key(mapped_path)
                || newly_excluded_paths.contains(mapped_path))
            && !is_workspace_file_eligible(&ws_root, mapped_path, &state.config.exclude_paths)
        {
            cf.delta = "unverified".into();
            cf.confidence = "unverified".into();
            cf.resolution = None;
            cf.reason = Some("excluded_by_modified_config".into());
            unverified.push(cf);
        } else {
            fixed.push(cf);
        }
    }

    // Unmatched active target findings -> added.
    let mut added: Vec<ChangeFinding> = Vec::new();
    for (ti, tf) in target_findings.drain(..).enumerate() {
        if target_matched[ti] || tf.suppression.is_some() {
            continue;
        }
        added.push(to_change_finding(
            state,
            &target_buffers,
            &tf,
            DeltaMeta {
                delta: "added",
                confidence: "verified_local",
                resolution: None,
                reason: None,
                baseline_path: None,
                baseline_range: None,
            },
        ));
    }

    sort_change_findings(&mut added);
    sort_change_findings(&mut fixed);
    sort_change_findings(&mut unverified);

    let domains = build_domain_summaries(&added, &fixed, &unverified, false);
    ChangesResult {
        root: root_str,
        scope: scope.as_str().to_string(),
        base_ref,
        base_commit,
        head_commit: git_ctx.head_commit,
        changed_files,
        unstaged_files,
        config_modified,
        truncated,
        stale: false,
        domains,
        added,
        fixed,
        unverified,
        unchanged_count,
        error: String::new(),
    }
}

/// Convenience helper for CLI `fouine diff` with lazy workspace indexing.
pub fn run_cli_diff(
    workspace_root: &Path,
    pack: CompiledRulePack,
    exclude_paths: Vec<String>,
    ignores: Vec<fouine_rules::IgnoreEntry>,
    cache_dir: Option<PathBuf>,
    params: &ChangesParams,
) -> ChangesResult {
    let abs = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let uri = format!("file://{}", abs.to_string_lossy().replace('\\', "/"));
    let mut state = LspServerState::new(uri, cache_dir);
    state.disk_root = Some(abs);
    state.pack = pack;
    state.config.exclude_paths = exclude_paths;
    state.config.ignores = ignores;
    compute_changes(&mut state, params)
}

pub fn matches_fail_on(res: &ChangesResult, fail_on: &str) -> bool {
    let target = fail_on.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    res.added.iter().any(|f| match target.as_str() {
        "any" => true,
        "secret" | "secrets" => f.category == "secret",
        "critical" => f.severity == "critical",
        "high" => matches!(f.severity.as_str(), "critical" | "high"),
        "medium" => matches!(f.severity.as_str(), "critical" | "high" | "medium"),
        _ => false,
    })
}

pub fn format_text(res: &ChangesResult) -> String {
    if !res.error.is_empty() {
        return format!("fouine diff error: {}\n", res.error);
    }
    let mut out = String::new();
    let base_short = res
        .base_commit
        .as_deref()
        .map(|s| &s[..s.len().min(7)])
        .unwrap_or(&res.base_ref);
    out.push_str(&format!(
        "fouine diff ({}, base {} · {} file(s) changed)\n",
        res.scope, base_short, res.changed_files
    ));
    if res.scope == "staged" && res.changed_files == 0 && res.unstaged_files > 0 {
        out.push_str(&format!(
            "Nothing staged yet ({} unstaged file(s)).\n",
            res.unstaged_files
        ));
        return out;
    }
    if res.config_modified {
        out.push_str(
            "! Policy or scanner config modified — PR gate enforces target-branch config.\n",
        );
    }
    if res.truncated {
        out.push_str("! Large diff truncated (rerun with --all-files for every changed file).\n");
    }
    out.push_str(&format!(
        "+{} added · ✓{} fixed · ~{} unverified\n",
        res.added.len(),
        res.fixed.len(),
        res.unverified.len()
    ));
    if !res.added.is_empty() {
        out.push_str("\nAdded:\n");
        for f in &res.added {
            out.push_str(&format!(
                "  + [{}] {} ({}) {}:{} — {}\n",
                f.severity,
                f.rule_id,
                f.category,
                f.path,
                f.range.start.line + 1,
                f.title
            ));
        }
    }
    if !res.fixed.is_empty() {
        out.push_str("\nFixed:\n");
        for f in &res.fixed {
            let res_tag = f.resolution.as_deref().unwrap_or("removed");
            out.push_str(&format!(
                "  ✓ [{}] {} ({}) {}:{} [{}]\n",
                f.severity,
                f.rule_id,
                f.category,
                f.path,
                f.range.start.line + 1,
                res_tag
            ));
        }
    }
    if !res.unverified.is_empty() {
        out.push_str("\nUnverified:\n");
        for f in &res.unverified {
            let why = f.reason.as_deref().unwrap_or("unverified");
            out.push_str(&format!(
                "  ~ [{}] {} {}:{} ({})\n",
                f.severity,
                f.rule_id,
                f.path,
                f.range.start.line + 1,
                why
            ));
        }
    }
    out
}

impl LspServerState {
    pub fn changes_json(&mut self, params: &ChangesParams) -> Value {
        serde_json::to_value(compute_changes(self, params)).unwrap_or_else(|e| {
            json!({
                "error": format!("failed to serialize changes: {e}"),
                "added": [],
                "fixed": [],
                "unverified": [],
                "domains": []
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

    fn temp_repo(name: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fouine_changes_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@hibou.local"]);
        git(&dir, &["config", "user.name", "Hibou Test"]);
        dir
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        run_git_text(dir, args).expect("git command failed")
    }

    fn init_state(dir: &Path) -> LspServerState {
        let uri = format!("file://{}", dir.to_string_lossy());
        let mut st = LspServerState::new(uri, None);
        st.disk_root = Some(dir.to_path_buf());
        st.pack = CompiledRulePack::embedded_default();
        st.index_workspace_from_disk();
        st
    }

    #[test]
    fn added_and_fixed_plus_line_drift_in_uncommitted_scope() {
        let dir = temp_repo("added_fixed");
        let py = "import subprocess\n\ndef ok(x):\n    return x\n\ndef bad(cmd):\n    subprocess.run(cmd, shell=True)\n";
        fs::write(dir.join("app.py"), py).unwrap();
        git(&dir, &["add", "app.py"]);
        git(&dir, &["commit", "-m", "initial"]);

        let mut st = init_state(&dir);
        // 1) Insert blank lines above `bad` without fixing it -> 0 added, 0 fixed!
        let shifted = format!("\n\n\n{py}");
        let rp = RepoPath::new("app.py").unwrap();
        st.open_buffers.insert(rp.clone());
        st.did_open_or_change(rp.clone(), shifted);
        let drift_res = compute_changes(&mut st, &ChangesParams::default());
        assert!(drift_res.error.is_empty(), "err: {}", drift_res.error);
        assert_eq!(drift_res.added.len(), 0, "added: {:?}", drift_res.added);
        assert_eq!(drift_res.fixed.len(), 0, "fixed: {:?}", drift_res.fixed);
        assert!(drift_res.unchanged_count >= 1);

        // 2) Fix `bad` and introduce an AWS key secret -> +1 added (secret), >=1 fixed!
        let aws_key = format!("AKIA{}", "QWE2RTYU3IOP4ASD");
        let fixed_and_secret = format!("def ok(x):\n    return x\n\nAWS = \"{aws_key}\"\n");
        st.did_open_or_change(rp, fixed_and_secret);
        let delta_res = compute_changes(&mut st, &ChangesParams::default());
        assert!(
            delta_res.added.iter().any(|f| f.category == "secret"),
            "expected secret added: {:?}",
            delta_res.added
        );
        assert!(
            !delta_res.fixed.is_empty(),
            "expected baseline finding fixed: {:?}",
            delta_res.fixed
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_staging_uses_index_blob_not_working_tree() {
        let dir = temp_repo("partial_stage");
        fs::write(dir.join("cfg.py"), "A = 1\n").unwrap();
        git(&dir, &["add", "cfg.py"]);
        git(&dir, &["commit", "-m", "init"]);

        // Stage clean edit, leave AWS key unstaged in working tree.
        fs::write(dir.join("cfg.py"), "A = 2\n").unwrap();
        git(&dir, &["add", "cfg.py"]);
        let aws_key = format!("AKIA{}", "QWE2RTYU3IOP4ASD");
        fs::write(
            dir.join("cfg.py"),
            format!("A = 2\nSECRET = \"{aws_key}\"\n"),
        )
        .unwrap();

        let mut st = init_state(&dir);
        let staged = compute_changes(
            &mut st,
            &ChangesParams {
                scope: Some("staged".into()),
                ..Default::default()
            },
        );
        assert_eq!(staged.added.len(), 0, "staged added: {:?}", staged.added);
        assert_eq!(staged.unstaged_files, 1);

        let uncommitted = compute_changes(&mut st, &ChangesParams::default());
        assert!(
            uncommitted.added.iter().any(|f| f.category == "secret"),
            "expected secret in uncommitted: {:?}",
            uncommitted.added
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_staged_with_unstaged_edits_reports_unstaged_count() {
        let dir = temp_repo("empty_staged");
        fs::write(dir.join("a.py"), "x = 1\n").unwrap();
        git(&dir, &["add", "a.py"]);
        git(&dir, &["commit", "-m", "init"]);

        fs::write(dir.join("a.py"), "x = 2\n").unwrap();
        let mut st = init_state(&dir);
        let res = compute_changes(
            &mut st,
            &ChangesParams {
                scope: Some("staged".into()),
                ..Default::default()
            },
        );
        assert_eq!(res.changed_files, 0);
        assert_eq!(res.unstaged_files, 1);
        assert!(format_text(&res).contains("Nothing staged yet"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_preserves_existing_finding_without_churn() {
        let dir = temp_repo("rename");
        let py = "import subprocess\n\ndef bad(cmd):\n    subprocess.run(cmd, shell=True)\n";
        fs::write(dir.join("old.py"), py).unwrap();
        git(&dir, &["add", "old.py"]);
        git(&dir, &["commit", "-m", "init"]);

        git(&dir, &["mv", "old.py", "new.py"]);
        let mut st = init_state(&dir);
        let res = compute_changes(&mut st, &ChangesParams::default());
        assert_eq!(res.added.len(), 0, "added on rename: {:?}", res.added);
        assert_eq!(res.fixed.len(), 0, "fixed on rename: {:?}", res.fixed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn initial_repo_without_head_treats_staged_findings_as_added() {
        let dir = temp_repo("no_head");
        let aws_key = format!("AKIA{}", "QWE2RTYU3IOP4ASD");
        fs::write(dir.join("init.py"), format!("AWS = \"{aws_key}\"\n")).unwrap();
        git(&dir, &["add", "init.py"]);
        let mut st = init_state(&dir);
        let res = compute_changes(
            &mut st,
            &ChangesParams {
                scope: Some("staged".into()),
                ..Default::default()
            },
        );
        assert_eq!(res.base_ref, "(initial)");
        assert!(res.base_commit.is_none());
        assert!(!res.added.is_empty());
        assert_eq!(res.fixed.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn modified_fouineignore_marks_excluded_baseline_finding_unverified() {
        let dir = temp_repo("fouineignore");
        let py = "import subprocess\n\ndef bad(cmd):\n    subprocess.run(cmd, shell=True)\n";
        fs::write(dir.join("app.py"), py).unwrap();
        git(&dir, &["add", "app.py"]);
        git(&dir, &["commit", "-m", "init"]);

        fs::write(dir.join(".fouineignore"), "app.py\n").unwrap();
        let mut st = init_state(&dir);
        let res = compute_changes(&mut st, &ChangesParams::default());
        assert!(res.config_modified);
        assert_eq!(res.fixed.len(), 0);
        assert!(
            res.unverified
                .iter()
                .any(|f| f.reason.as_deref() == Some("excluded_by_modified_config")),
            "expected excluded_by_modified_config in unverified: {:?}",
            res.unverified
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn untracked_nested_git_repo_is_skipped() {
        let dir = temp_repo("nested_git");
        fs::write(dir.join("main.py"), "x = 1\n").unwrap();
        git(&dir, &["add", "main.py"]);
        git(&dir, &["commit", "-m", "init"]);

        let nested = dir.join("subrepo");
        fs::create_dir_all(&nested).unwrap();
        git(&nested, &["init"]);
        fs::write(
            nested.join("vuln.py"),
            "import subprocess\n\ndef bad(cmd):\n    subprocess.run(cmd, shell=True)\n",
        )
        .unwrap();

        let mut st = init_state(&dir);
        let res = compute_changes(&mut st, &ChangesParams::default());
        assert_eq!(res.changed_files, 0, "expected nested git repo skipped");
        assert!(
            res.added.is_empty(),
            "expected no findings from nested repo: {:?}",
            res.added
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_leading_dash_branch_ref_without_git_flag_injection() {
        let dir = temp_repo("branch_flag_inj");
        fs::write(dir.join("main.py"), "x = 1\n").unwrap();
        git(&dir, &["add", "main.py"]);
        git(&dir, &["commit", "-m", "init"]);

        let mut st = init_state(&dir);
        let res = compute_changes(
            &mut st,
            &ChangesParams {
                scope: Some("branch".into()),
                default_branch: Some("--help".into()),
                ..Default::default()
            },
        );
        assert!(
            res.error.contains("invalid branch reference"),
            "expected flag injection rejection error, got {:?}",
            res.error
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_diff_fast_path_detects_env_secret_without_code_changes() {
        let dir = temp_repo("cli_fast_path");
        fs::write(dir.join("main.py"), "x = 1\n").unwrap();
        git(&dir, &["add", "main.py"]);
        git(&dir, &["commit", "-m", "init"]);

        let clean = run_cli_diff(
            &dir,
            CompiledRulePack::embedded_default(),
            Vec::new(),
            Vec::new(),
            None,
            &ChangesParams::default(),
        );
        assert_eq!(clean.changed_files, 0);
        assert!(clean.added.is_empty());

        let aws_key = format!("AKIA{}", "QWE2RTYU3IOP4ASD");
        fs::write(dir.join(".env"), format!("AWS_ACCESS_KEY_ID={aws_key}\n")).unwrap();
        let dirty = run_cli_diff(
            &dir,
            CompiledRulePack::embedded_default(),
            Vec::new(),
            Vec::new(),
            None,
            &ChangesParams::default(),
        );
        assert_eq!(dirty.changed_files, 1);
        assert!(
            dirty.added.iter().any(|f| f.category == "secret"),
            "expected secret in .env, got {:?}",
            dirty.added
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
