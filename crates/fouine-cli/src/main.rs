#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};

use fouine_bench::{
    RunnerSpec, compare_observations, execute_bench_run, parse_ghas_alerts,
    parse_sarif_observations, parse_sonarqube_issues, parse_veracode_xml,
    render_bench_run_markdown, render_scorecard_markdown,
};
use fouine_cache::{Fpack, LocalCas, RemoteAccess, RemoteCasClient, RemoteEndpoint};
use fouine_core::{ContentDigest, DetSet, FuelLimits, RepoPath};
use fouine_rules::{CompiledRulePack, verify::evaluate_annotations};
use fouine_scheduler::{ResourceBudget, ResourceProfile, parse_memory_size};
use fouine_worker::{
    ScanConfig, load_workspace_files, run_worker_stage1_shard, scan_directory,
    scan_workspace_in_memory,
};

#[derive(Parser)]
#[command(
    name = "fouine",
    version,
    about = "Fast, deterministic SAST and Infrastructure-as-Code scanner with shared Merkle cache"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository or directory (Code SAST + IaC) and optionally emit SARIF 2.1.0.
    Scan {
        #[arg(default_value = ".")]
        target: PathBuf,
        #[arg(long)]
        sarif_output: Option<PathBuf>,
        #[arg(short = 'j', long)]
        jobs: Option<usize>,
        #[arg(long)]
        max_memory: Option<String>,
        #[arg(long, default_value = "balanced")]
        profile: String,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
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
        #[arg(long)]
        rpack: Option<PathBuf>,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        debug_disable_prefilter: bool,
        #[arg(long)]
        fail_on_findings: bool,
    },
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
    },
    /// Run the long-lived stdio Language Server (`fouine lsp --stdio`).
    Lsp {
        #[arg(long, default_value_t = true)]
        stdio: bool,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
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
    /// Strictly offline multi-scanner differential benchmarking (`CodeQL`, `SonarQube`, `Veracode`, `OpenGrep`).
    Bench {
        #[command(subcommand)]
        action: BenchAction,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    Compile {
        dir: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    Verify {
        dir: PathBuf,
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
    Compare {
        #[arg(long)]
        candidate: PathBuf,
        /// One or more `<kind>=<path>` baselines (`codeql=`, `ghas=`, `sonar=`, `veracode=`, `opengrep=`).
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
        /// One or more `<name>=<shell-command>` runner specs using `{target}`, `{out}`, `{scratch}`.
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

fn dispatch(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Scan {
            target,
            sarif_output,
            jobs,
            max_memory,
            profile,
            cache_dir,
            remote_cache,
            remote_org,
            remote_repo,
            remote_ref,
            remote_write,
            scip,
            no_cache,
            rpack,
            rules,
            debug_disable_prefilter,
            fail_on_findings,
        } => {
            let pack = load_rule_pack(rpack.as_deref(), rules.as_deref())?;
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

            let effective_cache_dir = if no_cache { None } else { cache_dir.clone() };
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

            let config = ScanConfig {
                budget,
                limits: FuelLimits::default(),
                cache_dir: effective_cache_dir.clone(),
                scip_index: scip,
                force_spill: false,
                debug_disable_prefilter,
                engine_version: env!("CARGO_PKG_VERSION").to_string(),
                base_commit_sha: None,
            };

            let out = scan_directory(&target, &pack, &config)?;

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

            for f in &out.findings {
                let cwe = f
                    .cwe_ids
                    .first()
                    .map(|c| format!("CWE-{c}"))
                    .unwrap_or_else(|| "CWE-none".into());
                let sup_tag = if f.suppression.is_some() {
                    " [suppressed]"
                } else {
                    ""
                };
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
            eprintln!(
                "fouine: scanned {} units ({} recomputed, {} cached), {} active findings ({} suppressed)",
                out.units.len(),
                out.recomputed_units,
                out.cached_units,
                active_count,
                suppressed_count
            );

            if fail_on_findings && active_count > 0 {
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
        } => {
            if shard_total == 0 || shard_index >= shard_total {
                return Err(format!(
                    "invalid shard range `{shard_index}/{shard_total}`: require shard_total >= 1 and shard_index < shard_total"
                )
                .into());
            }
            let files = load_workspace_files(&target)?;
            let pack = CompiledRulePack::builtin_default();
            let cas = LocalCas::new(&cache_dir);
            let (units, recomputed) = run_worker_stage1_shard(
                &files,
                &pack,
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
        } => {
            fouine_lsp::run_stdio_server(cache_dir)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Rules { action } => match action {
            RulesAction::Compile { dir, output } => {
                let yaml_files = collect_yaml_rules(&dir)?;
                let refs: Vec<(&str, &str)> = yaml_files
                    .iter()
                    .map(|(n, s)| (n.as_str(), s.as_str()))
                    .collect();
                let pack = CompiledRulePack::compile_yaml_documents(&refs)?;
                fs::write(&output, pack.to_bytes()?)?;
                println!(
                    "compiled {} rules into {} (blake3:{})",
                    pack.rules.len(),
                    output.display(),
                    pack.rpack_digest.to_hex()
                );
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::Verify { dir } => {
                let yaml_files = collect_yaml_rules(&dir)?;
                let refs: Vec<(&str, &str)> = yaml_files
                    .iter()
                    .map(|(n, s)| (n.as_str(), s.as_str()))
                    .collect();
                let mut pack = CompiledRulePack::builtin_default();
                if !refs.is_empty() {
                    let custom = CompiledRulePack::compile_yaml_documents(&refs)?;
                    pack = pack.merge_rules(&custom);
                }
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
                let report = evaluate_annotations(&fixture_vec, &hits);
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
            BenchAction::Compare {
                candidate,
                baselines,
                source_root,
                out_dir,
            } => {
                let cand_str = fs::read_to_string(&candidate)?;
                let cand_obs = parse_sarif_observations("fouine", &cand_str)?;

                let pack = CompiledRulePack::builtin_default();
                let supported_cwes: DetSet<u32> = pack
                    .rules
                    .iter()
                    .flat_map(|r| r.cwe_ids.iter().copied())
                    .collect();
                let scan_out = scan_directory(&source_root, &pack, &ScanConfig::default())?;

                let mut reports = Vec::new();
                for spec in baselines {
                    let (kind, path_str) = spec
                        .split_once('=')
                        .ok_or("baseline must be formatted as <kind>=<path>")?;
                    let body = fs::read_to_string(path_str)?;
                    let base_obs = match kind.to_ascii_lowercase().as_str() {
                        "ghas" => parse_ghas_alerts(&body)?,
                        "sonar" | "sonarqube" => parse_sonarqube_issues(&body)?,
                        "veracode" => parse_veracode_xml(&body),
                        _ => parse_sarif_observations(kind, &body)?,
                    };
                    reports.push(compare_observations(
                        kind,
                        &cand_obs,
                        &base_obs,
                        &scan_out.units,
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
    }
}

fn load_rule_pack(
    rpack: Option<&Path>,
    rules_dir: Option<&Path>,
) -> Result<CompiledRulePack, Box<dyn std::error::Error>> {
    if let Some(path) = rpack {
        let bytes = fs::read(path)?;
        return Ok(CompiledRulePack::from_bytes(&bytes)?);
    }
    if let Some(dir) = rules_dir {
        let docs = collect_yaml_rules(dir)?;
        let refs: Vec<(&str, &str)> = docs.iter().map(|(n, s)| (n.as_str(), s.as_str())).collect();
        return Ok(CompiledRulePack::compile_yaml_documents(&refs)?);
    }
    Ok(CompiledRulePack::builtin_default())
}

fn collect_yaml_rules(dir: &Path) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    collect_yaml_rec(dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_yaml_rec(
    dir: &Path,
    out: &mut Vec<(String, String)>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_rec(&path, out)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext, "yaml" | "yml")
        {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".k8s.yaml")
                || fname == "Chart.yaml"
                || fname.starts_with("values")
                || fname.starts_with("kustomization.")
            {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path)
                && (text.contains("apiVersion: fouine.hibou.dev/v1")
                    || (!text.contains("apiVersion:")
                        && (text.contains("\nrules:") || text.starts_with("rules:"))))
            {
                out.push((path.display().to_string(), text));
            }
        }
    }
    Ok(())
}
