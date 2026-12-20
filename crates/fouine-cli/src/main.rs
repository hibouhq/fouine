#![forbid(unsafe_code)]

mod rules_cmd;
mod rust_test_scope;

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Parser, Subcommand};

use fouine_bench::{
    RunnerSpec, compare_observations, execute_bench_run, parse_sarif_observations,
    render_bench_run_markdown, render_scorecard_markdown, validate_comparison_scanner,
};
use fouine_cache::{Fpack, LocalCas, RemoteAccess, RemoteCasClient, RemoteEndpoint};
use fouine_core::{ContentDigest, DetSet, FuelLimits, RepoPath};
use fouine_rules::{CompiledRulePack, UpgradeLevel};
use fouine_scheduler::{ResourceBudget, ResourceProfile, parse_memory_size};
use fouine_taint::FindingSeverity;
use fouine_worker::{
    ScanConfig, load_workspace_files, run_worker_stage1_shard, scan_directory, scan_targets,
    scan_workspace_in_memory,
};
use rules_cmd::{
    ResolveOptions, cmd_rules_diff, cmd_rules_pull, cmd_rules_pull_with_policy, cmd_rules_push,
    cmd_rules_push_signed, cmd_rules_show, cmd_rules_upgrade, collect_yaml_rules,
    load_retired_ids_from_dir, resolve_scan_setup,
};

#[derive(Parser)]
#[command(
    name = "fouine",
    version = fouine_core::ENGINE_VERSION,
    about = "Fast, deterministic SAST and Infrastructure-as-Code scanner with shared Merkle cache"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args)]
struct ScanArgs {
    /// One or more target directories/files (defaults to `.`; supports `-- <target_1> [<target_2>...]`).
    #[arg(default_value = ".")]
    targets: Vec<PathBuf>,
    #[arg(long)]
    sarif_output: Option<PathBuf>,
    #[arg(short = 'j', long)]
    jobs: Option<usize>,
    #[arg(long)]
    max_memory: Option<String>,
    #[arg(long, default_value = "balanced")]
    profile: String,
    #[arg(long, env = "FOUINE_CACHE_DIR")]
    cache_dir: Option<PathBuf>,
    #[arg(long)]
    rpack_cache_dir: Option<PathBuf>,
    #[arg(long)]
    remote_cache: Option<String>,
    #[arg(long, default_value = "hibouhq")]
    remote_org: String,
    #[arg(long, default_value = "default")]
    remote_repo: String,
    #[arg(long, default_value = "latest")]
    remote_ref: String,
    #[arg(long)]
    remote_write: bool,
    #[arg(long)]
    scip: Option<PathBuf>,
    #[arg(long)]
    no_cache: bool,
    /// Explicit `.fouine.yaml` path (env: `FOUINE_CONFIG`).
    #[arg(long, env = "FOUINE_CONFIG")]
    config: Option<PathBuf>,
    /// Hibou-managed mode: ignores `.fouine.yaml` policy fields in favor of plan-pinned `--rpack` flags (`ADR-014 §4.5`).
    #[arg(long)]
    managed: bool,
    /// Repeatable exact base `.rpack` stack (omits embedded Layer 1 unless `embedded` is listed).
    #[arg(long = "rpack", env = "FOUINE_RPACK", value_delimiter = ',')]
    rpacks: Vec<PathBuf>,
    /// Repeatable custom `.rpack` files appended on top of default Layer 1.
    #[arg(long = "extra-rpack")]
    extra_rpacks: Vec<PathBuf>,
    /// Ephemeral one-shot SemVer version or `embedded` without editing `.fouine.yaml`.
    #[arg(long, env = "FOUINE_RULES_VERSION")]
    rules_version: Option<String>,
    #[arg(long)]
    rules: Option<PathBuf>,
    #[arg(long)]
    no_default_rules: bool,
    #[arg(long)]
    no_repo_rules: bool,
    #[arg(long)]
    no_repo_ignore: bool,
    #[arg(long)]
    allow_repo_ignore: bool,
    /// Repeatable glob exclusions (`--exclude=vendor/**`).
    #[arg(long = "exclude")]
    excludes: Vec<String>,
    /// Repeatable rule IDs to disable (`--exclude-rule H-JAVA-011`).
    #[arg(long = "exclude-rule")]
    exclude_rules: Vec<String>,
    /// Omit findings inside Rust items gated by #[cfg(test)].
    #[arg(long)]
    exclude_rust_tests: bool,
    /// Optional ISO `YYYY-MM-DD` date for deterministic `.fouine.yaml` `ignore[].expires` evaluation.
    #[arg(long)]
    reference_date: Option<String>,
    #[arg(long)]
    debug_disable_prefilter: bool,
    #[arg(long)]
    fail_on_findings: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository or one or more target paths (Code SAST + IaC) and optionally emit SARIF 2.1.0.
    Scan(Box<ScanArgs>),
    /// Run a stateless distributed Stage 1 shard worker (`--shard-index k --shard-total N`).
    Worker {
        #[arg(default_value = ".")]
        target: PathBuf,
        #[arg(long, default_value_t = 0)]
        shard_index: usize,
        #[arg(long, default_value_t = 1)]
        shard_total: usize,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        managed: bool,
        #[arg(long = "rpack", env = "FOUINE_RPACK", value_delimiter = ',')]
        rpacks: Vec<PathBuf>,
        #[arg(long, env = "FOUINE_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long)]
        rpack_cache_dir: Option<PathBuf>,
    },
    /// Run the long-lived stdio Language Server (`fouine lsp --stdio`).
    Lsp {
        #[arg(long, default_value_t = true)]
        stdio: bool,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long)]
        managed: bool,
        #[arg(long = "rpack", env = "FOUINE_RPACK", value_delimiter = ',')]
        rpacks: Vec<PathBuf>,
        #[arg(long, env = "FOUINE_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long)]
        rpack_cache_dir: Option<PathBuf>,
        #[arg(long = "exclude")]
        exclude_paths: Vec<String>,
    },
    /// Compile and verify OpenGrep/native YAML rules and test fixtures.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Inspect, verify, sync, or garbage-collect local and remote `.fpack` CAS archives.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Strictly offline differential comparison of SARIF reports from open-source scanners.
    Bench {
        #[command(subcommand)]
        action: BenchAction,
    },
    /// Show security findings added or fixed in uncommitted, staged, or branch changes.
    Diff {
        /// Workspace directory (defaults to `.`).
        #[arg(default_value = ".")]
        workspace: PathBuf,
        /// Compare working tree + open edits against HEAD (default).
        #[arg(long, conflicts_with_all = ["staged", "branch"])]
        uncommitted: bool,
        /// Compare strictly git index blobs against HEAD.
        #[arg(long, conflicts_with_all = ["uncommitted", "branch"])]
        staged: bool,
        /// Compare working tree against merge-base with <BASE> (defaults to repo default branch).
        #[arg(long, num_args = 0..=1, default_missing_value = "", conflicts_with_all = ["uncommitted", "staged"])]
        branch: Option<String>,
        /// Restrict diff to matching paths or globs.
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Lift the 200-file interactive cap for large refactors.
        #[arg(long)]
        all_files: bool,
        /// Output format: text, json, or sarif.
        #[arg(long, default_value = "text")]
        format: String,
        /// Exit 1 when any added finding matches: secret, critical, high, or any.
        #[arg(long)]
        fail_on: Option<String>,
        #[arg(long, env = "FOUINE_CACHE_DIR")]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        no_cache: bool,
        #[arg(long, env = "FOUINE_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long = "exclude")]
        exclude_paths: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// Verify the official signed checksums, pack version and engine compatibility offline.
    VerifyRelease {
        rpack: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        sigstore_dir: PathBuf,
    },
    /// Compile YAML rules & taint models into a deterministic `FRPK` `.rpack` bundle.
    Compile {
        dir: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long, default_value = fouine_core::ENGINE_VERSION)]
        bundle_version: String,
        /// Optional explicit minimum engine SemVer stamped into `.rpack` (auto-bumped on v2 models).
        #[arg(long)]
        min_engine_version: Option<String>,
    },
    /// Verify `// ruleid:` and `// ok:` annotated rule fixtures.
    Verify {
        dir: PathBuf,
        /// Optional compiled FRPK v2 `.rpack` bundle to verify against `dir` without YAML sources.
        #[arg(long)]
        rpack: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        min_assertions: usize,
    },
    /// Push a compiled `.rpack` to an OCI v2 registry (`ghcr.io`, GitLab, Codeberg, Forgejo, Artifactory) and update `:index`.
    Push {
        oci_ref: String,
        rpack: PathBuf,
        #[arg(long)]
        tests: Option<PathBuf>,
        #[arg(long)]
        publisher: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long, default_value = "default")]
        key_id: String,
        #[arg(long, default_value_t = 1)]
        snapshot_epoch: u64,
        #[arg(long)]
        expires_at: Option<String>,
        #[arg(long, env = "FOUINE_RPACK_SIGNING_KEY")]
        signing_key: Option<String>,
        #[arg(long, env = "FOUINE_OCI_TOKEN")]
        token: Option<String>,
    },
    /// Fetch and verify rulepacks pinned in `.fouine.yaml` into the stateless blob cache (`ADR-014 §4.4`).
    Pull {
        /// Optional explicit OCI ref to cache (otherwise pulls all pins in `.fouine.yaml`).
        oci_ref: Option<String>,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, env = "FOUINE_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long)]
        rpack_cache_dir: Option<PathBuf>,
        /// Optional JSON `PublisherTrustPolicy` enabling full signed-manifest verification.
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        #[arg(long)]
        min_snapshot_epoch: Option<u64>,
        /// Require official keyless proof files under DIR/<version>/ before caching.
        #[arg(long)]
        sigstore_dir: Option<PathBuf>,
        #[arg(long, env = "FOUINE_OCI_TOKEN")]
        token: Option<String>,
    },
    /// Upgrade pinned rulepacks in `.fouine.yaml` (defaults to `--major` compatible with running engine).
    Upgrade {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long, env = "FOUINE_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long)]
        rpack_cache_dir: Option<PathBuf>,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["minor", "patch"])]
        major: bool,
        #[arg(long, conflicts_with_all = ["major", "patch"])]
        minor: bool,
        #[arg(long, conflicts_with_all = ["major", "minor"])]
        patch: bool,
        #[arg(long)]
        dry_run: bool,
        /// Preview exact codebase finding delta (`+ introduced`, `- eliminated`) using warm `.fpack` CAS.
        #[arg(long)]
        impact: Option<PathBuf>,
        #[arg(long)]
        default_registry: Option<String>,
        /// Require official keyless proof files under DIR/<version>/ before caching.
        #[arg(long)]
        sigstore_dir: Option<PathBuf>,
        #[arg(long, env = "FOUINE_OCI_TOKEN")]
        token: Option<String>,
    },
    /// Diff two `.rpack` bundles offline (compiled definition patch + optional warm-CAS `--impact <dir>` finding delta).
    Diff {
        /// Base pack (omit both args to diff `embedded` vs `.fouine.yaml` stack).
        from: Option<String>,
        /// Target pack (when only `from` is provided, compares `embedded` against `from`).
        to: Option<String>,
        #[arg(short = 'p', long)]
        patch: bool,
        #[arg(long)]
        impact: Option<PathBuf>,
        #[arg(long)]
        rpack_cache_dir: Option<PathBuf>,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
    /// Print the compiled definition and metadata of a rule.
    Show {
        rule_id: String,
        #[arg(long)]
        rpack: Option<PathBuf>,
    },
    /// Import Kingfisher YAML rules into a `fouine.hibou.dev/v1` SecretRulePack YAML.
    ImportKingfisher {
        input: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    /// Generate a fresh Ed25519 signing/verifying keypair for signed OCI `.rpack` releases.
    Keygen,
    /// Scaffold a minimal external author rulepack directory (`ADR-019 §2`).
    Init {
        dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "Apache-2.0")]
        license: String,
    },
    /// Search a signed, metadata-only rulepack catalog snapshot offline (`ADR-071 §1`).
    Search {
        query: String,
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        language: Option<String>,
        #[arg(long)]
        concern: Option<String>,
    },
}

#[derive(Subcommand)]
enum CacheAction {
    Verify {
        #[arg(long)]
        root: PathBuf,
        digest: String,
    },
    Inspect {
        #[arg(long)]
        root: PathBuf,
    },
    Push {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        remote: String,
        #[arg(long, default_value = "hibouhq")]
        org: String,
        #[arg(long, default_value = "default")]
        repo: String,
        #[arg(long, env = "FOUINE_CACHE_WRITE_TOKEN")]
        token: Option<String>,
    },
    Pull {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        remote: String,
        #[arg(long, default_value = "hibouhq")]
        org: String,
        #[arg(long, default_value = "default")]
        repo: String,
        #[arg(long, default_value = "latest")]
        git_ref: String,
        #[arg(long, env = "FOUINE_CACHE_READ_TOKEN")]
        token: Option<String>,
    },
    Gc {
        #[arg(long)]
        root: PathBuf,
    },
}

#[derive(Subcommand)]
enum BenchAction {
    /// Score internal CI evidence against a separately reviewed, pinned holdout.
    Score {
        #[arg(long)]
        labels: PathBuf,
        #[arg(long)]
        labels_sha256: String,
        #[arg(long, required = true)]
        observations: Vec<PathBuf>,
    },
    Compare {
        #[arg(long)]
        candidate: PathBuf,
        /// One or more `<scanner>=<path.sarif>` SARIF 2.1.0 baselines (`opengrep=`, `spotbugs=`, `trivy=`, ...).
        #[arg(long = "baseline", required = true)]
        baselines: Vec<String>,
        #[arg(long, default_value = ".")]
        source_root: PathBuf,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    Run {
        #[arg(long, default_value = ".")]
        target: PathBuf,
        /// One or more `<name>=<program> [args...]` specs with `{target}`, `{out}`, `{scratch}`.
        /// Use quotes to group arguments and a wrapper script for shell pipelines or redirects.
        #[arg(long = "runner", required = true)]
        runners: Vec<String>,
        #[arg(long)]
        cold_and_warm: bool,
        #[arg(long, default_value = "./bench-run")]
        out_dir: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("fouine: {error}");
            ExitCode::FAILURE
        }
    }
}

/// CLI-only monotonic timer for stderr UX stats (never enters deterministic IR or SARIF).
#[allow(clippy::disallowed_methods)]
fn cli_wall_clock_now() -> std::time::Instant {
    std::time::Instant::now()
}

/// CLI-only UTC ISO date (`YYYY-MM-DD`) so `.fouine.yaml` `ignore[].expires` is enforced
/// when `--reference-date` is omitted. Library `ScanConfig::default()` stays wall-clock-free.
#[allow(clippy::disallowed_methods)]
fn current_utc_iso_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil-from-days algorithm (UTC, Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn is_subtarget_of_enclosing_workspace(target: &Path) -> bool {
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let (Ok(canon_cwd), Ok(canon_target)) = (fs::canonicalize(&cwd), fs::canonicalize(target))
    else {
        return false;
    };
    if canon_target == canon_cwd || !canon_target.starts_with(&canon_cwd) {
        return false;
    }
    if canon_target.is_dir() && canon_target.join(".git").exists() {
        return false;
    }
    let mut cur = canon_target.parent();
    while let Some(dir) = cur {
        if dir.join(".git").exists()
            || dir.join(".fouine.yaml").exists()
            || dir.join(".fouineignore").exists()
        {
            return true;
        }
        if dir == canon_cwd {
            break;
        }
        cur = dir.parent();
    }
    false
}

fn dispatch(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Scan(args) => {
            let ScanArgs {
                targets,
                sarif_output,
                jobs,
                max_memory,
                profile,
                cache_dir,
                rpack_cache_dir,
                remote_cache,
                remote_org,
                remote_repo,
                remote_ref,
                remote_write,
                scip,
                no_cache,
                config,
                managed,
                rpacks,
                extra_rpacks,
                rules_version,
                rules,
                no_default_rules,
                no_repo_rules,
                no_repo_ignore,
                allow_repo_ignore,
                excludes,
                exclude_rules,
                exclude_rust_tests,
                reference_date,
                debug_disable_prefilter,
                fail_on_findings,
            } = *args;
            let (workspace_root, sub_targets): (PathBuf, Vec<PathBuf>) =
                if targets.len() == 1 && is_subtarget_of_enclosing_workspace(&targets[0]) {
                    (PathBuf::from("."), targets)
                } else if targets.len() == 1 && targets[0].is_dir() {
                    (targets[0].clone(), Vec::new())
                } else if targets.len() == 1 && targets[0].is_file() {
                    let parent = targets[0]
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .to_path_buf();
                    let fname = targets[0]
                        .file_name()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| targets[0].clone());
                    (parent, vec![fname])
                } else {
                    (PathBuf::from("."), targets)
                };

            let resolved = resolve_scan_setup(&ResolveOptions {
                workspace_root: &workspace_root,
                config_path: config.as_deref(),
                managed,
                rpacks: &rpacks,
                extra_rpacks: &extra_rpacks,
                rules_version: rules_version.as_deref(),
                rules_dir: rules.as_deref(),
                no_default_rules,
                no_repo_rules,
                no_repo_ignore,
                allow_repo_ignore,
                cli_exclude_paths: &excludes,
                cli_exclude_rules: &exclude_rules,
                rpack_cache_dir: rpack_cache_dir.as_deref(),
            })?;

            let detected = ResourceBudget::detect().unwrap_or(ResourceBudget {
                jobs: 2,
                max_memory_bytes: None,
            });
            let prof = ResourceProfile::parse(&profile).ok_or_else(|| {
                format!("unknown --profile `{profile}`; expected `ci-max`, `balanced`, or `ide-bg`")
            })?;
            let mut budget = detected.apply_profile(prof);
            if let Some(j) = jobs {
                budget.jobs = j.max(1);
            }
            if let Some(mem_str) = max_memory {
                budget.max_memory_bytes = Some(parse_memory_size(&mem_str)?);
            }

            let scan_started = cli_wall_clock_now();
            let effective_cache_dir = if no_cache {
                None
            } else {
                Some(cache_dir.unwrap_or_else(LocalCas::default_user_cache_dir))
            };
            // Auto-hydrate from remote CAS when `--remote-cache` + `--cache-dir` are configured (`ADR-006`).
            if let (Some(remote_uri), Some(local_dir)) = (&remote_cache, &effective_cache_dir) {
                let endpoint = RemoteEndpoint::parse(remote_uri)?;
                let token = std::env::var("FOUINE_CACHE_READ_TOKEN").ok();
                let client = RemoteCasClient::new(endpoint, RemoteAccess::ReadOnly, token)?;
                let cas = LocalCas::new(local_dir);
                if let Err(err) =
                    client.hydrate_cas(&cas, &remote_org, &remote_repo, &remote_ref, None)
                {
                    eprintln!(
                        "fouine: remote cache hydrate skipped ({err}); falling back to cold/local scan"
                    );
                }
            }

            let scan_cfg = ScanConfig {
                budget,
                limits: FuelLimits::default(),
                cache_dir: effective_cache_dir.clone(),
                scip_index: scip,
                force_spill: false,
                debug_disable_prefilter,
                engine_version: fouine_core::ENGINE_VERSION.to_string(),
                base_commit_sha: None,
                exclude_paths: resolved.exclude_paths,
                ignores: resolved.ignores,
                reference_date: reference_date.or_else(|| Some(current_utc_iso_date())),
                rulepacks: resolved.provenance,
                partial_scope: exclude_rust_tests,
                target_paths: Vec::new(),
                extra_notifications: resolved.extra_notifications,
                max_cache_bytes: None,
            };

            let mut out = if sub_targets.is_empty() {
                scan_directory(&workspace_root, &resolved.pack, &scan_cfg)?
            } else {
                scan_targets(&workspace_root, &sub_targets, &resolved.pack, &scan_cfg)?
            };

            if exclude_rust_tests {
                let excluded = rust_test_scope::filter_findings(
                    &workspace_root,
                    scan_cfg.limits.max_file_bytes,
                    &mut out,
                );
                if excluded > 0 {
                    eprintln!("fouine: omitted {excluded} Rust test-only findings");
                }
            }

            if remote_write
                && let (Some(remote_uri), Some(local_dir)) = (&remote_cache, &effective_cache_dir)
            {
                let endpoint = RemoteEndpoint::parse(remote_uri)?;
                let token = std::env::var("FOUINE_CACHE_WRITE_TOKEN").ok();
                let client = RemoteCasClient::new(endpoint, RemoteAccess::ReadWrite, token)?;
                let cas = LocalCas::new(local_dir);
                client.push_cas(&cas, &remote_org, &remote_repo, &remote_ref, None)?;
            }
            if let Some(sarif_path) = sarif_output {
                let bytes = out.sarif.to_pretty_bytes()?;
                if let Some(parent) = sarif_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&sarif_path, bytes)?;
            }

            let active_count = out
                .findings
                .iter()
                .filter(|f| f.suppression.is_none())
                .count();
            let suppressed_count = out.findings.len() - active_count;

            let rich = std::io::IsTerminal::is_terminal(&std::io::stdout());
            for f in &out.findings {
                let label = f.concern.label(rich);
                let cwe = f
                    .cwe_ids
                    .first()
                    .map(|c| format!("{label} · CWE-{c}"))
                    .unwrap_or_else(|| label.into());
                let sup_tag = if f.suppression.is_some() {
                    " [suppressed]"
                } else {
                    ""
                };
                if f.rule_name == f.rule_id.as_str() {
                    println!(
                        "[{cwe}] {} {}:{}:{}{} - {}",
                        f.rule_id,
                        f.path,
                        f.region.start_line,
                        f.region.start_column,
                        sup_tag,
                        f.message
                    );
                } else {
                    println!(
                        "[{cwe}] {} ({}) {}:{}:{}{} - {}",
                        f.rule_id,
                        f.rule_name,
                        f.path,
                        f.region.start_line,
                        f.region.start_column,
                        sup_tag,
                        f.message
                    );
                }
            }
            let gaps = out
                .notifications
                .iter()
                .filter(|n| !matches!(n, fouine_sarif::ScanNotification::Info { .. }))
                .count();
            let cov = out
                .sarif
                .runs
                .first()
                .and_then(|r| r.properties.as_ref())
                .map(|p| &p.hibou_coverage);
            let eff_excluded = cov
                .map(|c| c.excluded_paths.len())
                .unwrap_or(scan_cfg.exclude_paths.len());
            let eff_partial = cov.is_some_and(|c| c.effective_scope != "full");
            if gaps > 0 || !sub_targets.is_empty() || eff_excluded > 0 || eff_partial {
                eprintln!(
                    "fouine: incomplete workspace coverage ({gaps} diagnostics, {} selected targets, {eff_excluded} exclusions). Review scope and SARIF notifications before interpreting absent findings.",
                    sub_targets.len(),
                );
            }
            let elapsed = scan_started.elapsed();
            let elapsed_str = if elapsed.as_secs() >= 1 {
                format!("{:.2}s", elapsed.as_secs_f64())
            } else {
                format!("{}ms", elapsed.as_millis())
            };
            let code_units = out.recomputed_units + out.cached_units;
            let cache_note = match &effective_cache_dir {
                Some(dir) => format!("cache: {}", dir.display()),
                None => "cache: disabled".to_string(),
            };
            eprintln!(
                "fouine: scanned {} units ({} code: {} recomputed, {} cached; {} iac) | summaries: {} cached, {} recomputed, {} early-cutoff | {} active findings ({} suppressed) | {} ({})",
                out.total_units,
                code_units,
                out.recomputed_units,
                out.cached_units,
                out.iac_units,
                out.stats.cache_hits,
                out.stats.recomputed_sccs,
                out.stats.early_cutoff_hits,
                active_count,
                suppressed_count,
                elapsed_str,
                cache_note
            );

            let failed_threshold = if let Some(min_sev) = resolved.fail_on_severity {
                out.findings
                    .iter()
                    .any(|f| f.suppression.is_none() && severity_meets(f.severity, min_sev))
            } else {
                false
            };

            if (fail_on_findings && active_count > 0) || failed_threshold {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Worker {
            target,
            shard_index,
            shard_total,
            cache_dir,
            managed,
            rpacks,
            config,
            rpack_cache_dir,
        } => {
            if shard_total == 0 || shard_index >= shard_total {
                return Err(format!(
                    "invalid shard range `{shard_index}/{shard_total}`: require shard_total >= 1 and shard_index < shard_total"
                )
                .into());
            }
            let resolved = resolve_scan_setup(&ResolveOptions {
                workspace_root: &target,
                config_path: config.as_deref(),
                managed,
                rpacks: &rpacks,
                extra_rpacks: &[],
                rules_version: None,
                rules_dir: None,
                no_default_rules: false,
                no_repo_rules: false,
                no_repo_ignore: true,
                allow_repo_ignore: false,
                cli_exclude_paths: &[],
                cli_exclude_rules: &[],
                rpack_cache_dir: rpack_cache_dir.as_deref(),
            })?;
            let files = load_workspace_files(&target)?;
            let cas = LocalCas::new(&cache_dir);
            let (units, recomputed) = run_worker_stage1_shard(
                &files,
                &resolved.pack,
                &ScanConfig::default(),
                shard_index,
                shard_total,
                &cas,
            );
            println!(
                "worker shard {shard_index}/{shard_total}: processed {} units ({recomputed} recomputed)",
                units.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Lsp {
            stdio: _,
            cache_dir,
            workspace,
            managed,
            rpacks,
            config,
            rpack_cache_dir,
            exclude_paths,
        } => {
            let resolved = resolve_scan_setup(&ResolveOptions {
                workspace_root: &workspace,
                config_path: config.as_deref(),
                managed,
                rpacks: &rpacks,
                extra_rpacks: &[],
                rules_version: None,
                rules_dir: None,
                no_default_rules: false,
                no_repo_rules: false,
                no_repo_ignore: false,
                allow_repo_ignore: false,
                cli_exclude_paths: &exclude_paths,
                cli_exclude_rules: &[],
                rpack_cache_dir: rpack_cache_dir.as_deref(),
            })?;
            fouine_lsp::run_stdio_server_with_options(fouine_lsp::LspStartOptions {
                cache_dir,
                workspace_root: Some(workspace),
                pack: resolved.pack,
                exclude_paths: resolved.exclude_paths,
                ignores: resolved.ignores,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Rules { action } => match action {
            RulesAction::Compile {
                dir,
                output,
                namespace,
                bundle_version,
                min_engine_version,
            } => {
                let yaml_files = collect_yaml_rules(&dir)?;
                let refs: Vec<(&str, &str)> = yaml_files
                    .iter()
                    .map(|(n, s)| (n.as_str(), s.as_str()))
                    .collect();
                let epoch = std::env::var("SOURCE_DATE_EPOCH")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut pack = CompiledRulePack::compile_yaml_documents_with_options(
                    &refs,
                    namespace.as_deref(),
                    false,
                )?
                .with_bundle_version(bundle_version)
                .with_bundle_epoch(epoch);
                let retired = load_retired_ids_from_dir(&dir)?;
                fouine_rules::validate_pack_namespaces_with_retired(
                    &pack,
                    namespace.as_deref(),
                    retired.as_ref(),
                )?;
                if let Some(min_v) = min_engine_version {
                    pack = pack.with_min_engine_version(min_v);
                }
                fs::write(&output, pack.to_bytes()?)?;
                let total_rules = pack.rules.len() + pack.secret_rules.len();
                if pack.secret_rules.is_empty() {
                    println!(
                        "compiled {} rules into {} (v{}, blake3:{})",
                        total_rules,
                        output.display(),
                        pack.bundle_version,
                        pack.rpack_digest.to_hex()
                    );
                } else {
                    println!(
                        "compiled {} rules ({} SAST/IaC/Meta, {} secret) into {} (v{}, blake3:{})",
                        total_rules,
                        pack.rules.len(),
                        pack.secret_rules.len(),
                        output.display(),
                        pack.bundle_version,
                        pack.rpack_digest.to_hex()
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Verify {
                dir,
                rpack,
                min_assertions,
            } => {
                let (pack, required_rule_ids, known_ids) = if let Some(rpack_path) = rpack {
                    let bytes = fouine_cache::oci::read_rpack(&rpack_path)?;
                    let loaded = CompiledRulePack::from_bytes_for_engine(
                        &bytes,
                        fouine_core::ENGINE_VERSION,
                    )?;
                    let required: Vec<String> = loaded
                        .rules
                        .iter()
                        .map(|r| r.id.as_str().to_string())
                        .filter(|id| id != "H-META-001")
                        .collect();
                    let known = loaded.known_rule_ids();
                    (loaded, required, known)
                } else {
                    let yaml_files = collect_yaml_rules(&dir)?;
                    let refs: Vec<(&str, &str)> = yaml_files
                        .iter()
                        .map(|(n, s)| (n.as_str(), s.as_str()))
                        .collect();
                    let mut pack = CompiledRulePack::embedded_default();
                    let retired = load_retired_ids_from_dir(&dir)?;
                    let mut required_rule_ids = Vec::new();
                    if !refs.is_empty() {
                        let custom = CompiledRulePack::compile_yaml_documents(&refs)?;
                        required_rule_ids = custom
                            .rules
                            .iter()
                            .map(|r| r.id.as_str().to_string())
                            .filter(|id| id != "H-META-001")
                            .collect();
                        pack = pack.merge_rules(&custom);
                        if dir.file_name().and_then(|s| s.to_str()) == Some("rules") {
                            fouine_rules::validate_pack_namespaces_with_retired(
                                &custom,
                                None,
                                retired.as_ref(),
                            )?;
                        }
                    }
                    let mut known_ids = pack.known_rule_ids();
                    if let Some(ref retired_set) = retired {
                        for rid in retired_set {
                            known_ids.remove(rid);
                        }
                    }
                    (pack, required_rule_ids, known_ids)
                };
                let fixtures = load_workspace_files(&dir)?;
                let out = scan_workspace_in_memory(&fixtures, &pack, &ScanConfig::default());
                let hits: DetSet<(RepoPath, String, u32)> = out
                    .findings
                    .iter()
                    .filter(|f| f.suppression.is_none())
                    .map(|f| {
                        (
                            f.path.clone(),
                            f.rule_id.as_str().to_string(),
                            f.region.start_line,
                        )
                    })
                    .collect();
                let fixture_vec: Vec<(RepoPath, String)> = fixtures.into_iter().collect();
                let report = fouine_rules::verify::evaluate_annotations_with_options(
                    &fixture_vec,
                    &hits,
                    Some(&known_ids),
                    (!required_rule_ids.is_empty()).then_some(required_rule_ids.as_slice()),
                    min_assertions,
                );
                println!(
                    "verified {} rules ({} positive, {} negative assertions): {} failures",
                    report.rules_checked,
                    report.positive_assertions,
                    report.negative_assertions,
                    report.failures.len()
                );
                for fail in &report.failures {
                    eprintln!(
                        "  FAIL {}:{} [{}]: {}",
                        fail.path, fail.line, fail.rule_id, fail.reason
                    );
                }
                if report.is_ok() {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::FAILURE)
                }
            }
            RulesAction::Push {
                oci_ref,
                rpack,
                tests,
                publisher,
                namespace,
                key_id,
                snapshot_epoch,
                expires_at,
                signing_key,
                token,
            } => {
                if let (Some(pub_name), Some(sk_hex)) =
                    (publisher.as_deref(), signing_key.as_deref())
                {
                    cmd_rules_push_signed(
                        &oci_ref,
                        &rpack,
                        tests.as_deref(),
                        pub_name,
                        namespace.as_deref(),
                        &key_id,
                        snapshot_epoch,
                        expires_at.as_deref(),
                        sk_hex,
                        token,
                    )?;
                } else {
                    cmd_rules_push(&oci_ref, &rpack, signing_key.as_deref(), token)?;
                }
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Pull {
                oci_ref,
                workspace,
                config,
                rpack_cache_dir,
                trust_policy,
                min_snapshot_epoch,
                sigstore_dir,
                token,
            } => {
                if trust_policy.is_some() && sigstore_dir.is_some() {
                    return Err(
                        "select either an official Sigstore proof or a private trust policy".into(),
                    );
                }
                if let Some(policy_path) = trust_policy.as_deref() {
                    cmd_rules_pull_with_policy(
                        &workspace,
                        config.as_deref(),
                        rpack_cache_dir.as_deref(),
                        oci_ref.as_deref(),
                        policy_path,
                        min_snapshot_epoch,
                        &current_utc_iso_date(),
                        token,
                    )?;
                } else {
                    cmd_rules_pull(
                        &workspace,
                        config.as_deref(),
                        rpack_cache_dir.as_deref(),
                        oci_ref.as_deref(),
                        sigstore_dir.as_deref(),
                        token,
                    )?;
                }
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::VerifyRelease {
                rpack,
                version,
                sigstore_dir,
            } => {
                rules_cmd::verify_release(&rpack, &version, &sigstore_dir)?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Upgrade {
                workspace,
                config,
                rpack_cache_dir,
                cache_dir,
                major: _,
                minor,
                patch,
                dry_run,
                impact,
                default_registry,
                sigstore_dir,
                token,
            } => {
                let level = if patch {
                    UpgradeLevel::Patch
                } else if minor {
                    UpgradeLevel::Minor
                } else {
                    UpgradeLevel::Major
                };
                cmd_rules_upgrade(
                    &workspace,
                    config.as_deref(),
                    rpack_cache_dir.as_deref(),
                    cache_dir.as_deref(),
                    level,
                    dry_run,
                    impact.as_deref(),
                    default_registry.as_deref(),
                    sigstore_dir.as_deref(),
                    token,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Diff {
                from,
                to,
                patch,
                impact,
                rpack_cache_dir,
                cache_dir,
            } => {
                match (from, to) {
                    (Some(a), Some(b)) => cmd_rules_diff(
                        &a,
                        &b,
                        patch,
                        impact.as_deref(),
                        rpack_cache_dir.as_deref(),
                        cache_dir.as_deref(),
                    )?,
                    (Some(target_pack), None) => cmd_rules_diff(
                        "embedded",
                        &target_pack,
                        patch,
                        impact.as_deref(),
                        rpack_cache_dir.as_deref(),
                        cache_dir.as_deref(),
                    )?,
                    (None, _) => {
                        let resolved = resolve_scan_setup(&ResolveOptions {
                            workspace_root: Path::new("."),
                            config_path: None,
                            managed: false,
                            rpacks: &[],
                            extra_rpacks: &[],
                            rules_version: None,
                            rules_dir: None,
                            no_default_rules: false,
                            no_repo_rules: false,
                            no_repo_ignore: false,
                            allow_repo_ignore: false,
                            cli_exclude_paths: &[],
                            cli_exclude_rules: &[],
                            rpack_cache_dir: rpack_cache_dir.as_deref(),
                        })?;
                        let base = CompiledRulePack::embedded_default();
                        let diff = fouine_rules::diff_packs(&base, &resolved.pack);
                        if patch {
                            print!("{}", diff.render_patch());
                        } else {
                            print!("{}", diff.render_summary());
                        }
                        if let Some(dir) = impact.as_deref() {
                            let cfg = ScanConfig {
                                cache_dir,
                                ..Default::default()
                            };
                            let b_out = scan_directory(dir, &base, &cfg)?;
                            let a_out = scan_directory(dir, &resolved.pack, &cfg)?;
                            let imp = fouine_rules::diff_findings(&b_out.findings, &a_out.findings);
                            print!("{}", imp.render());
                        }
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Show { rule_id, rpack } => {
                cmd_rules_show(&rule_id, rpack.as_deref())?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::ImportKingfisher { input, output } => {
                rules_cmd::cmd_rules_import_kingfisher(&input, &output)?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Keygen => {
                rules_cmd::cmd_rules_keygen()?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Init { dir, name, license } => {
                rules_cmd::cmd_rules_init(&dir, &name, &license)?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Search {
                query,
                catalog,
                language,
                concern,
            } => {
                rules_cmd::cmd_rules_search(
                    &query,
                    &catalog,
                    language.as_deref(),
                    concern.as_deref(),
                )?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Cache { action } => match action {
            CacheAction::Verify { root, digest } => {
                let digest = ContentDigest::from_hex(&digest)?;
                let pack = LocalCas::new(root).get_pack(digest)?;
                let entries = Fpack::decode(&pack)?;
                println!("verified {} entries in pack {digest}", entries.len());
                Ok(ExitCode::SUCCESS)
            }
            CacheAction::Inspect { root } => {
                let (packs, bytes) = LocalCas::new(root).inspect_stats()?;
                println!("packs: {packs}, total_bytes: {bytes}");
                Ok(ExitCode::SUCCESS)
            }
            CacheAction::Push {
                root,
                remote,
                org,
                repo,
                token,
            } => {
                let endpoint = RemoteEndpoint::parse(&remote)?;
                match endpoint {
                    RemoteEndpoint::LocalMirror { root: mirror } => {
                        let count = LocalCas::new(root)
                            .sync_to_local_mirror(&mirror, RemoteAccess::ReadWrite)?;
                        println!("pushed {count} packs to {}", mirror.display());
                    }
                    other => {
                        let client = RemoteCasClient::new(other, RemoteAccess::ReadWrite, token)?;
                        let cas = LocalCas::new(&root);
                        let pushed = client.push_cas(&cas, &org, &repo, "latest", None)?;
                        println!(
                            "pushed {pushed} missing pack(s) + manifest to {remote} ({org}/{repo})"
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            CacheAction::Pull {
                root,
                remote,
                org,
                repo,
                git_ref,
                token,
            } => {
                let endpoint = RemoteEndpoint::parse(&remote)?;
                let cas = LocalCas::new(&root);
                match endpoint {
                    RemoteEndpoint::LocalMirror { root: mirror } => {
                        let count = LocalCas::new(mirror)
                            .sync_to_local_mirror(&root, RemoteAccess::ReadWrite)?;
                        println!("pulled {count} packs into {}", root.display());
                    }
                    other => {
                        let client = RemoteCasClient::new(other, RemoteAccess::ReadOnly, token)?;
                        let count = client.hydrate_cas(&cas, &org, &repo, &git_ref, None)?;
                        println!("hydrated {count} pack(s) + manifest for {org}/{repo}@{git_ref}");
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            CacheAction::Gc { root } => {
                let removed = LocalCas::new(root).gc_unreferenced(&DetSet::new())?;
                println!("removed {removed} unreferenced packs");
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Bench { action } => match action {
            BenchAction::Score {
                labels,
                labels_sha256,
                observations,
            } => {
                use fouine_bench::holdout::{FrozenSuite, Observations};
                use std::io::Read;
                fn bounded(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                    let mut data = Vec::new();
                    const LIMIT: u64 = 32 * 1024 * 1024;
                    fs::File::open(path)?
                        .take(LIMIT + 1)
                        .read_to_end(&mut data)?;
                    if data.len() as u64 > LIMIT {
                        return Err("holdout input exceeds 32 MiB".into());
                    }
                    Ok(data)
                }
                let bytes = bounded(&labels)?;
                if fouine_cache::sha256_hex(&bytes) != labels_sha256 {
                    return Err("holdout labels digest mismatch".into());
                }
                let suite: FrozenSuite = serde_json::from_slice(&bytes)?;
                let mut results = Vec::new();
                for path in observations {
                    let bytes = bounded(&path)?;
                    let run: Observations = serde_json::from_slice(&bytes)?;
                    let tool = run.tool.clone();
                    let binary = run.binary_sha256.clone();
                    let score = suite.score(run, &labels_sha256)?;
                    results.push(serde_json::json!({"tool":tool,"binary_sha256":binary,"labels_sha256":labels_sha256,"observations_sha256":fouine_cache::sha256_hex(&bytes),"score":score}));
                }
                println!("{}", serde_json::to_string_pretty(&results)?);
                Ok(ExitCode::SUCCESS)
            }
            BenchAction::Compare {
                candidate,
                baselines,
                source_root,
                out_dir,
            } => {
                let cand_str = fs::read_to_string(&candidate)?;
                let cand_obs = parse_sarif_observations("fouine", &cand_str)?;

                let mut parsed_baselines = Vec::with_capacity(baselines.len());
                let mut needed_paths: DetSet<PathBuf> = DetSet::new();
                for obs in &cand_obs {
                    if fouine_worker::is_workspace_file_eligible(&source_root, &obs.path, &[])
                        && source_root.join(obs.path.as_str()).is_file()
                    {
                        needed_paths.insert(PathBuf::from(obs.path.as_str()));
                    }
                }
                for spec in baselines {
                    let (kind, path_str) = spec
                        .split_once('=')
                        .ok_or("baseline must be formatted as <scanner>=<path.sarif>")?;
                    if let Some(caveat) = validate_comparison_scanner(kind)? {
                        eprintln!("fouine: note: `{kind}` comparison conditions: {caveat}");
                    }
                    let body = fs::read_to_string(path_str)?;
                    let base_obs = parse_sarif_observations(kind, &body)?;
                    for obs in &base_obs {
                        if fouine_worker::is_workspace_file_eligible(&source_root, &obs.path, &[])
                            && source_root.join(obs.path.as_str()).is_file()
                        {
                            needed_paths.insert(PathBuf::from(obs.path.as_str()));
                        }
                    }
                    parsed_baselines.push((kind.to_string(), base_obs));
                }

                let pack = CompiledRulePack::builtin_default();
                let supported_cwes: DetSet<u32> = pack
                    .rules
                    .iter()
                    .flat_map(|r| r.cwe_ids.iter().copied())
                    .collect();
                let units = if needed_paths.is_empty() {
                    Vec::new()
                } else {
                    let targets: Vec<PathBuf> = needed_paths.into_iter().collect();
                    let mut cfg = ScanConfig::default();
                    cfg.budget.jobs = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4);
                    fouine_worker::scan_targets(&source_root, &targets, &pack, &cfg)?.units
                };

                let mut reports = Vec::new();
                for (kind, base_obs) in &parsed_baselines {
                    reports.push(compare_observations(
                        kind,
                        &cand_obs,
                        base_obs,
                        &units,
                        &supported_cwes,
                    ));
                }

                let scorecard = render_scorecard_markdown(&reports);
                if let Some(dir) = out_dir {
                    fs::create_dir_all(&dir)?;
                    fs::write(dir.join("scorecard.md"), &scorecard)?;
                    fs::write(
                        dir.join("comparison.json"),
                        serde_json::to_vec_pretty(&reports)?,
                    )?;
                }
                print!("{scorecard}");
                Ok(ExitCode::SUCCESS)
            }
            BenchAction::Run {
                target,
                runners,
                cold_and_warm,
                out_dir,
            } => {
                let mut specs = Vec::with_capacity(runners.len());
                for r in runners {
                    let (name, cmd) = r
                        .split_once('=')
                        .ok_or("runner must be formatted as <name>=<command>")?;
                    if let Some(caveat) = validate_comparison_scanner(name)? {
                        eprintln!("fouine: note: `{name}` comparison conditions: {caveat}");
                    }
                    specs.push(RunnerSpec {
                        name: name.to_string(),
                        command_template: cmd.to_string(),
                    });
                }
                let metrics = execute_bench_run(&target, &specs, cold_and_warm, &out_dir)?;
                let md = render_bench_run_markdown(&metrics);
                fs::write(
                    out_dir.join("metrics.json"),
                    serde_json::to_vec_pretty(&metrics)?,
                )?;
                fs::write(out_dir.join("scorecard.md"), &md)?;
                print!("{md}");
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Diff {
            workspace,
            uncommitted: _,
            staged,
            branch,
            paths,
            all_files,
            format,
            fail_on,
            cache_dir,
            no_cache,
            config,
            exclude_paths,
        } => {
            let resolved = resolve_scan_setup(&ResolveOptions {
                workspace_root: &workspace,
                config_path: config.as_deref(),
                managed: false,
                rpacks: &[],
                extra_rpacks: &[],
                rules_version: None,
                rules_dir: None,
                no_default_rules: false,
                no_repo_rules: false,
                no_repo_ignore: false,
                allow_repo_ignore: false,
                cli_exclude_paths: &exclude_paths,
                cli_exclude_rules: &[],
                rpack_cache_dir: None,
            })?;
            let effective_cache_dir = if no_cache {
                None
            } else {
                Some(cache_dir.unwrap_or_else(LocalCas::default_user_cache_dir))
            };
            let (scope, default_branch) = if staged {
                ("staged", None)
            } else if let Some(b) = branch {
                ("branch", if b.trim().is_empty() { None } else { Some(b) })
            } else {
                ("uncommitted", None)
            };
            let res = fouine_lsp::changes::run_cli_diff(
                &workspace,
                resolved.pack,
                resolved.exclude_paths,
                resolved.ignores,
                effective_cache_dir,
                &fouine_lsp::changes::ChangesParams {
                    root: None,
                    scope: Some(scope.to_string()),
                    paths: (!paths.is_empty()).then_some(paths),
                    base_ref: None,
                    default_branch,
                    include_unchanged_count: Some(true),
                    all_files: Some(all_files),
                },
            );
            if !res.error.is_empty() {
                if format.eq_ignore_ascii_case("json") {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    eprintln!("fouine diff: {}", res.error);
                }
                return Ok(ExitCode::from(2));
            }
            match format.to_ascii_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&res)?),
                "sarif" => {
                    let findings_val: Vec<serde_json::Value> = res
                        .added
                        .iter()
                        .map(|f| {
                            serde_json::json!({
                                "ruleId": f.rule_id,
                                "level": if f.severity == "low" { "note" } else if f.severity == "medium" { "warning" } else { "error" },
                                "message": { "text": f.title },
                                "locations": [{
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": f.path },
                                        "region": {
                                            "startLine": f.range.start.line + 1,
                                            "startColumn": f.range.start.character + 1
                                        }
                                    }
                                }],
                                "partialFingerprints": { "hibou/matchBasedId/v1": f.match_based_id }
                            })
                        })
                        .collect();
                    let sarif = serde_json::json!({
                        "version": "2.1.0",
                        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                        "runs": [{
                            "tool": { "driver": { "name": "fouine", "version": fouine_core::ENGINE_VERSION } },
                            "results": findings_val
                        }]
                    });
                    println!("{}", serde_json::to_string_pretty(&sarif)?);
                }
                "text" | "" => print!("{}", fouine_lsp::changes::format_text(&res)),
                other => {
                    eprintln!(
                        "fouine diff: unknown --format `{other}` (expected text, json, or sarif)"
                    );
                    return Ok(ExitCode::from(2));
                }
            }
            if let Some(ref threshold) = fail_on
                && fouine_lsp::changes::matches_fail_on(&res, threshold)
            {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn severity_meets(actual: FindingSeverity, threshold: FindingSeverity) -> bool {
    match threshold {
        FindingSeverity::Error => actual == FindingSeverity::Error,
        FindingSeverity::Warning => {
            matches!(actual, FindingSeverity::Error | FindingSeverity::Warning)
        }
        FindingSeverity::Note => true,
    }
}
