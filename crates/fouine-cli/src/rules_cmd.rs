#![forbid(unsafe_code)]

//! Rulepack resolution, `.fouine.yaml` loading, OCI `upgrade`/`pull`/`push`, offline two-level
//! `diff [-p] [--impact <dir>]`, and `show` (`ADR-014 §4`).

use std::{
    fs,
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;

use fouine_cache::{OciRulepackClient, RulepackBlobCache, parse_ed25519_public_key, sha256_hex};
use fouine_core::DetSet;

fn current_engine_semver() -> SemVer {
    if fouine_core::is_dev_engine_version(fouine_core::ENGINE_VERSION) {
        return SemVer {
            major: u64::MAX,
            minor: 0,
            patch: 0,
        };
    }
    SemVer::parse(fouine_core::ENGINE_VERSION).unwrap_or(SemVer {
        major: 0,
        minor: 1,
        patch: 0,
    })
}
use fouine_rules::{
    CompiledRulePack, DefaultRulesSpec, IgnoreEntry, OciPackRef, RepoConfig, SemVer, UpgradeLevel,
    VersionCandidate, diff_findings, diff_packs, find_stale_ignore_ids, rewrite_config_pins,
    select_upgrade_candidate, validate_pack_namespaces,
};
use fouine_sarif::{RulepackProvenance, ScanNotification};
use fouine_taint::FindingSeverity;
use fouine_worker::{ScanConfig, scan_directory};

/// Generates a fresh Ed25519 signing/verifying keypair from OS entropy (`/dev/urandom`)
/// for optional self-hosted / air-gapped third-party rulepacks.
/// Official `hibouhq/fouine-rules` releases use keyless GitHub OIDC / Sigstore (`ADR-014 §4.1`).
pub fn cmd_rules_keygen() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    let mut urandom = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to read OS CSPRNG (/dev/urandom): {e}"))?;
    urandom.read_exact(&mut seed)?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let sk_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let vk_hex: String = vk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    println!("FOUINE_RPACK_SIGNING_KEY={sk_hex}");
    println!("publicKey: \"ed25519:{vk_hex}\"");
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ResolvedScanSetup {
    pub pack: CompiledRulePack,
    pub provenance: Vec<RulepackProvenance>,
    pub exclude_paths: Vec<String>,
    pub ignores: Vec<IgnoreEntry>,
    pub fail_on_severity: Option<FindingSeverity>,
    pub extra_notifications: Vec<ScanNotification>,
}

#[derive(Clone, Debug)]
pub struct ResolveOptions<'a> {
    pub workspace_root: &'a Path,
    pub config_path: Option<&'a Path>,
    pub managed: bool,
    pub rpacks: &'a [PathBuf],
    pub extra_rpacks: &'a [PathBuf],
    pub rules_version: Option<&'a str>,
    pub rules_dir: Option<&'a Path>,
    pub no_default_rules: bool,
    pub no_repo_rules: bool,
    pub no_repo_ignore: bool,
    pub allow_repo_ignore: bool,
    pub cli_exclude_paths: &'a [String],
    pub cli_exclude_rules: &'a [String],
    pub rpack_cache_dir: Option<&'a Path>,
}

/// Discovers `.fouine.yaml` or `.fouine/config.yaml` under `workspace_root` (or explicit `--config`).
pub fn discover_config_path(workspace_root: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let root_yaml = workspace_root.join(".fouine.yaml");
    if root_yaml.is_file() {
        return Some(root_yaml);
    }
    let nested = workspace_root.join(".fouine/config.yaml");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

pub struct LoadedRepoConfig {
    pub path: PathBuf,
    pub raw: String,
    pub config: RepoConfig,
}

pub fn load_repo_config(
    workspace_root: &Path,
    explicit: Option<&Path>,
) -> Result<Option<LoadedRepoConfig>, Box<dyn std::error::Error>> {
    let Some(path) = discover_config_path(workspace_root, explicit) else {
        return Ok(None);
    };
    let raw = fs::read_to_string(&path)?;
    let config = RepoConfig::parse_yaml(&raw)?;
    Ok(Some(LoadedRepoConfig { path, raw, config }))
}

fn rulepack_cache(override_dir: Option<&Path>) -> RulepackBlobCache {
    match override_dir {
        Some(dir) => RulepackBlobCache::new(dir),
        None => RulepackBlobCache::default_user_cache(),
    }
}

fn load_cached_pack_for_ref(
    cache: &RulepackBlobCache,
    raw_ref: &str,
    as_alias: Option<&str>,
) -> Result<(CompiledRulePack, RulepackProvenance), Box<dyn std::error::Error>> {
    if raw_ref == "embedded" {
        let p = CompiledRulePack::embedded_default();
        let prov = RulepackProvenance {
            pack_ref: "embedded".into(),
            version: p.bundle_version.clone(),
            sha256: None,
            blake3: format!("blake3:{}", p.rpack_digest.to_hex()),
        };
        return Ok((p, prov));
    }

    let parsed = OciPackRef::parse(raw_ref)?;
    let sha_opt = if let Some(ref d) = parsed.sha256 {
        cache
            .resolve_ref_alias(&format!("sha256:{d}"))
            .or_else(|| Some(d.clone()))
    } else if let Some(ref tag) = parsed.tag {
        cache.resolve_ref_alias(&format!(
            "{}/{}:{tag}",
            parsed.base_url(),
            parsed.repository
        ))
    } else {
        None
    };

    let sha = sha_opt.ok_or_else(|| {
        format!(
            "pinned rulepack `{raw_ref}` is not in local cache ({}); run `fouine rules pull` first (fouine scan stays 100% offline)",
            cache.root().display()
        )
    })?;

    let bytes = cache.get_blob(&sha).map_err(|_| {
        format!(
            "rulepack `{raw_ref}` (sha256:{sha}) missing or corrupt in {}; run `fouine rules pull`",
            cache.root().display()
        )
    })?;
    let pack = CompiledRulePack::from_bytes_for_engine(&bytes, fouine_core::ENGINE_VERSION)?;
    let expected_ns = parsed.expected_namespace(as_alias);
    validate_pack_namespaces(&pack, expected_ns.as_deref())?;

    let prov = RulepackProvenance {
        pack_ref: parsed.display_ref(),
        version: pack.bundle_version.clone(),
        sha256: Some(sha256_hex(&bytes)),
        blake3: format!("blake3:{}", pack.rpack_digest.to_hex()),
    };
    Ok((pack, prov))
}

fn load_rpack_file(
    path: &Path,
) -> Result<(CompiledRulePack, RulepackProvenance), Box<dyn std::error::Error>> {
    if path == Path::new("embedded") {
        let p = CompiledRulePack::embedded_default();
        let prov = RulepackProvenance {
            pack_ref: "embedded".into(),
            version: p.bundle_version.clone(),
            sha256: None,
            blake3: format!("blake3:{}", p.rpack_digest.to_hex()),
        };
        return Ok((p, prov));
    }
    let bytes = fs::read(path)?;
    let sha = sha256_hex(&bytes);
    let pack = CompiledRulePack::from_bytes_for_engine(&bytes, fouine_core::ENGINE_VERSION)?;
    let prov = RulepackProvenance {
        pack_ref: path.display().to_string(),
        version: pack.bundle_version.clone(),
        sha256: Some(sha),
        blake3: format!("blake3:{}", pack.rpack_digest.to_hex()),
    };
    Ok((pack, prov))
}

/// Resolves the effective rulepack stack, repo config, `.fouine/{models,rules}/` overlay,
/// `--managed` policy enforcement, and SARIF notices (`ADR-014 §4.5–§4.6`).
pub fn resolve_scan_setup(
    opts: &ResolveOptions<'_>,
) -> Result<ResolvedScanSetup, Box<dyn std::error::Error>> {
    let cache = rulepack_cache(opts.rpack_cache_dir);
    let mut extra_notifications = Vec::new();
    let mut provenance = Vec::new();

    let repo_cfg_loaded = load_repo_config(opts.workspace_root, opts.config_path)?;
    let effective_repo_cfg = if opts.managed {
        if let Some(ref loaded) = repo_cfg_loaded {
            extra_notifications.push(ScanNotification::Info {
                descriptor_id: "fouine.info.managed_config_ignored".into(),
                detail: format!(
                    "Running in --managed mode; repository config `{}` policy fields were ignored in favor of Hibou plan",
                    loaded.path.display()
                ),
            });
        }
        None
    } else {
        repo_cfg_loaded.as_ref().map(|l| l.config.clone())
    };

    // 1. Base rulepack stack resolution (ADR-014 §4.6)
    let mut effective_pack: Option<CompiledRulePack> = None;

    if !opts.rpacks.is_empty() {
        for p in opts.rpacks {
            let (loaded, prov) = load_rpack_file(p)?;
            provenance.push(prov);
            effective_pack = Some(match effective_pack {
                Some(acc) => acc.merge_packs_strict(&loaded)?,
                None => loaded,
            });
        }
    } else if let Some(ver) = opts.rules_version {
        let (loaded, prov) = load_cached_pack_for_ref(&cache, ver, None)?;
        provenance.push(prov);
        effective_pack = Some(loaded);
    } else if opts.no_default_rules {
        effective_pack = Some(CompiledRulePack::empty());
    } else if let Some(ref cfg) = effective_repo_cfg {
        match &cfg.rules.default {
            DefaultRulesSpec::Embedded => {
                let p = CompiledRulePack::embedded_default();
                provenance.push(RulepackProvenance {
                    pack_ref: "embedded".into(),
                    version: p.bundle_version.clone(),
                    sha256: None,
                    blake3: format!("blake3:{}", p.rpack_digest.to_hex()),
                });
                effective_pack = Some(p);
            }
            DefaultRulesSpec::Disabled => {
                effective_pack = Some(CompiledRulePack::empty());
            }
            DefaultRulesSpec::Pinned(pin) => {
                let (loaded, prov) = load_cached_pack_for_ref(&cache, pin, None)?;
                provenance.push(prov);
                effective_pack = Some(loaded);
            }
        }
        for entry in &cfg.rules.packs {
            let (loaded, prov) =
                load_cached_pack_for_ref(&cache, &entry.pack_ref, entry.as_alias.as_deref())?;
            provenance.push(prov);
            effective_pack = Some(match effective_pack {
                Some(acc) => acc.merge_packs_strict(&loaded)?,
                None => loaded,
            });
        }
    } else if opts.rules_dir.is_none() {
        let p = CompiledRulePack::embedded_default();
        provenance.push(RulepackProvenance {
            pack_ref: "embedded".into(),
            version: p.bundle_version.clone(),
            sha256: None,
            blake3: format!("blake3:{}", p.rpack_digest.to_hex()),
        });
        effective_pack = Some(p);
    }

    // 2. Append any `--extra-rpack <path>` layers onto the base pack.
    for extra in opts.extra_rpacks {
        let (loaded, prov) = load_rpack_file(extra)?;
        provenance.push(prov);
        effective_pack = Some(match effective_pack {
            Some(acc) => acc.merge_packs_strict(&loaded)?,
            None => loaded,
        });
    }

    let mut pack = effective_pack.unwrap_or_else(CompiledRulePack::empty);

    // 3. Auto-discover additive in-repo `.fouine/models/` and `.fouine/rules/` (`ADR-014 §4.6`).
    if !opts.no_repo_rules {
        let mut local_docs = Vec::new();
        let models_dir = opts.workspace_root.join(".fouine/models");
        let rules_dir = opts.workspace_root.join(".fouine/rules");
        if models_dir.is_dir() {
            collect_yaml_rec(&models_dir, &mut local_docs)?;
        }
        if rules_dir.is_dir() {
            collect_yaml_rec(&rules_dir, &mut local_docs)?;
        }
        local_docs.sort_by(|a, b| a.0.cmp(&b.0));
        if !local_docs.is_empty() {
            let refs: Vec<(&str, &str)> = local_docs
                .iter()
                .map(|(n, s)| (n.as_str(), s.as_str()))
                .collect();
            let repo_local =
                CompiledRulePack::compile_yaml_documents_with_options(&refs, Some("local"), true)?;
            let (merged, collisions) = pack.merge_repo_local_rules(&repo_local);
            pack = merged;
            for detail in collisions {
                extra_notifications.push(ScanNotification::Info {
                    descriptor_id: "fouine.info.rule_id_collision".into(),
                    detail,
                });
            }
        }
    }

    // 4. Explicit CLI `--rules <dir>` overlay.
    if let Some(dir) = opts.rules_dir {
        let docs = collect_yaml_rules(dir)?;
        let refs: Vec<(&str, &str)> = docs.iter().map(|(n, s)| (n.as_str(), s.as_str())).collect();
        if !refs.is_empty() {
            let overlay = CompiledRulePack::compile_yaml_documents(&refs)?;
            provenance.push(RulepackProvenance {
                pack_ref: dir.display().to_string(),
                version: overlay.bundle_version.clone(),
                sha256: None,
                blake3: format!("blake3:{}", overlay.rpack_digest.to_hex()),
            });
            pack = if pack.rules.is_empty() && opts.rpacks.is_empty() && !opts.no_default_rules {
                overlay
            } else {
                pack.merge_rules(&overlay)
            };
        }
    }

    // 5. Apply `--exclude-rule <ID>`
    if !opts.cli_exclude_rules.is_empty() {
        let excluded: DetSet<String> = opts.cli_exclude_rules.iter().cloned().collect();
        pack = pack.exclude_rules(&excluded);
    }

    if pack.rules.is_empty() && pack.secret_rules.is_empty() {
        return Err(
            "effective rulepack contains 0 rules; refusing to emit an empty scan (ADR-014 §4.6)"
                .into(),
        );
    }

    let mut exclude_paths = Vec::new();
    if let Some(ref cfg) = effective_repo_cfg {
        exclude_paths.extend(cfg.scan.exclude_paths.iter().cloned());
    }
    exclude_paths.extend(opts.cli_exclude_paths.iter().cloned());
    exclude_paths.sort();
    exclude_paths.dedup();

    let ignores = if opts.no_repo_ignore || (opts.managed && !opts.allow_repo_ignore) {
        Vec::new()
    } else if let Some(ref loaded) = repo_cfg_loaded {
        loaded.config.ignore.clone()
    } else {
        Vec::new()
    };

    let fail_on_severity = effective_repo_cfg
        .as_ref()
        .and_then(RepoConfig::severity_threshold);

    Ok(ResolvedScanSetup {
        pack,
        provenance,
        exclude_paths,
        ignores,
        fail_on_severity,
        extra_notifications,
    })
}

pub fn collect_yaml_rules(dir: &Path) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    collect_yaml_rec(dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub fn collect_yaml_rec(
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

/// `fouine rules push <oci-ref> <rpack>` (`ADR-014 §4.1`).
pub fn cmd_rules_push(
    oci_ref_raw: &str,
    rpack_path: &Path,
    signing_key_hex: Option<&str>,
    token: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = fs::read(rpack_path)?;
    let pack = CompiledRulePack::from_bytes_for_engine(&bytes, fouine_core::ENGINE_VERSION)?;
    let parsed = OciPackRef::parse(oci_ref_raw)?;
    let version = parsed
        .tag
        .clone()
        .unwrap_or_else(|| pack.bundle_version.clone());

    let sk = match signing_key_hex {
        Some(hex) => Some(parse_signing_key_hex(hex)?),
        None => None,
    };

    let client = OciRulepackClient::new(token);
    let manifest_sha = client.push_rpack(
        &parsed.base_url(),
        &parsed.repository,
        &version,
        &pack.min_engine_version,
        pack.format_version,
        &bytes,
        sk.as_ref(),
    )?;
    println!(
        "pushed {}:{version}@sha256:{manifest_sha} ({} rules, {} bytes)",
        parsed
            .display_ref()
            .split(':')
            .next()
            .unwrap_or(oci_ref_raw),
        pack.rules.len(),
        bytes.len()
    );
    Ok(())
}

/// `fouine rules pull` — fetches & verifies all rulepacks pinned in `.fouine.yaml` (`ADR-014 §4.4`).
pub fn cmd_rules_pull(
    workspace_root: &Path,
    config_path: Option<&Path>,
    rpack_cache_dir: Option<&Path>,
    explicit_ref: Option<&str>,
    token: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache = rulepack_cache(rpack_cache_dir);
    let client = OciRulepackClient::new(token);

    let mut targets: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    if let Some(r) = explicit_ref {
        targets.push((r.to_string(), None, None));
    } else if let Some(loaded) = load_repo_config(workspace_root, config_path)? {
        if let DefaultRulesSpec::Pinned(pin) = loaded.config.rules.default {
            targets.push((pin, None, None));
        }
        for p in loaded.config.rules.packs {
            targets.push((p.pack_ref, p.as_alias, p.public_key));
        }
    }

    if targets.is_empty() {
        println!(
            "fouine rules pull: no external OCI rulepacks pinned in .fouine.yaml (using embedded default.rpack)"
        );
        return Ok(());
    }

    let env_pub_key = std::env::var("FOUINE_RPACK_PUBLIC_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let engine_ver = current_engine_semver();

    for (raw_ref, as_alias, pub_key_opt) in targets {
        let parsed = OciPackRef::parse(&raw_ref)?;
        let vk = match pub_key_opt.as_deref().or(env_pub_key.as_deref()) {
            Some(pk) => Some(parse_ed25519_public_key(pk)?),
            None => None,
        };
        let tag_or_dig = parsed.tag.as_deref().unwrap_or("");
        let pulled = client.pull_rpack(
            &parsed.base_url(),
            &parsed.repository,
            tag_or_dig,
            parsed.sha256.as_deref(),
            vk.as_ref(),
            &cache,
        )?;
        let pack = CompiledRulePack::from_bytes(&pulled.rpack_bytes)?;
        if pack.format_version > 1 {
            return Err(format!(
                "rulepack `{raw_ref}` uses unsupported format_version {}; please upgrade fouine",
                pack.format_version
            )
            .into());
        }
        if let Some(min_eng) = SemVer::parse(&pack.min_engine_version)
            && min_eng > engine_ver
        {
            return Err(format!(
                "rulepack `{raw_ref}` requires fouine >= {min_eng} (running {engine_ver})"
            )
            .into());
        }
        let expected_ns = parsed.expected_namespace(as_alias.as_deref());
        validate_pack_namespaces(&pack, expected_ns.as_deref())?;
        println!(
            "pulled {} -> {} ({} rules, sha256:{})",
            parsed.display_ref(),
            pulled.blob_path.display(),
            pack.rules.len(),
            pulled.manifest_sha256
        );
    }

    Ok(())
}

/// `fouine rules upgrade [--major|--minor|--patch] [--dry-run] [--impact <dir>]` (`ADR-014 §4.4`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_rules_upgrade(
    workspace_root: &Path,
    config_path: Option<&Path>,
    rpack_cache_dir: Option<&Path>,
    cas_dir: Option<&Path>,
    level: UpgradeLevel,
    dry_run: bool,
    impact_dir: Option<&Path>,
    default_registry_override: Option<&str>,
    token: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache = rulepack_cache(rpack_cache_dir);
    let client = OciRulepackClient::new(token);
    let engine_ver = current_engine_semver();

    let loaded_cfg = load_repo_config(workspace_root, config_path)?;
    let cfg_file_path = loaded_cfg
        .as_ref()
        .map(|l| l.path.clone())
        .or_else(|| config_path.map(Path::to_path_buf))
        .unwrap_or_else(|| workspace_root.join(".fouine.yaml"));
    let existing_raw = loaded_cfg.as_ref().map(|l| l.raw.clone());
    let cfg = loaded_cfg.map(|l| l.config).unwrap_or_default();

    let mut replacements: Vec<(String, String)> = Vec::new();
    let mut bootstrap_default: Option<String> = None;
    let mut before_pack: Option<CompiledRulePack> = None;
    let mut after_pack: Option<CompiledRulePack> = None;

    // 1. Check `rules.default` unless explicitly disabled.
    if cfg.rules.default != DefaultRulesSpec::Disabled {
        let (base_url, repo, cur_ver, old_pin_opt) = match &cfg.rules.default {
            DefaultRulesSpec::Pinned(pin) => {
                let parsed = OciPackRef::parse(pin)?;
                let cur = parsed.tag.as_deref().and_then(SemVer::parse);
                (
                    default_registry_override
                        .map(|u| u.trim_end_matches('/').to_string())
                        .unwrap_or_else(|| parsed.base_url()),
                    parsed.repository,
                    cur,
                    Some(pin.clone()),
                )
            }
            DefaultRulesSpec::Embedded => (
                default_registry_override
                    .map(|u| u.trim_end_matches('/').to_string())
                    .unwrap_or_else(|| format!("https://{}", fouine_rules::DEFAULT_OCI_REGISTRY)),
                fouine_rules::DEFAULT_OCI_REPO.to_string(),
                SemVer::parse(&CompiledRulePack::embedded_default().bundle_version),
                None,
            ),
            DefaultRulesSpec::Disabled => unreachable!(),
        };

        let old_p = match &old_pin_opt {
            Some(pin) => load_cached_pack_for_ref(&cache, pin, None)
                .map(|(p, _)| p)
                .unwrap_or_else(|_| CompiledRulePack::embedded_default()),
            None => CompiledRulePack::embedded_default(),
        };
        before_pack = Some(old_p.clone());

        let discovered = client.list_versions(&base_url, &repo)?;
        let cands: Vec<VersionCandidate> = discovered
            .into_iter()
            .filter_map(|d| {
                Some(VersionCandidate {
                    version: SemVer::parse(&d.version)?,
                    min_engine_version: SemVer::parse(&d.min_engine_version).unwrap_or(engine_ver),
                    format_version: d.format_version,
                    sha256: d.manifest_sha256,
                })
            })
            .collect();

        let sel = select_upgrade_candidate(cur_ver, &cands, engine_ver, 1, level);
        if let Some((blocked_v, req_eng)) = sel.newer_requires_engine {
            eprintln!(
                "note: newer official rulepack {blocked_v} available (requires fouine >= {req_eng})"
            );
        }
        if let Some(chosen) = sel.selected {
            let ver_str = chosen.version.to_string();
            let pulled = client.pull_rpack(
                &base_url,
                &repo,
                &ver_str,
                Some(&chosen.sha256),
                None,
                &cache,
            )?;
            let new_p = CompiledRulePack::from_bytes(&pulled.rpack_bytes)?;
            validate_pack_namespaces(&new_p, None)?;

            let diff = diff_packs(&old_p, &new_p);
            print!("{}", diff.render_summary());

            let stale = find_stale_ignore_ids(&cfg.ignore, &new_p);
            for sid in stale {
                eprintln!(
                    "warning: ignore rule ID `{sid}` in {} no longer exists in {ver_str}",
                    cfg_file_path.display()
                );
            }

            let new_pin = format!("{ver_str}@sha256:{}", pulled.manifest_sha256);
            match old_pin_opt {
                Some(old_pin) => replacements.push((old_pin, new_pin)),
                None => bootstrap_default = Some(new_pin),
            }
            after_pack = Some(new_p);
        } else {
            after_pack = Some(old_p);
        }
    }

    // 2. Check every custom pack in `rules.packs`.
    for entry in &cfg.rules.packs {
        let parsed = OciPackRef::parse(&entry.pack_ref)?;
        let cur_ver = parsed.tag.as_deref().and_then(SemVer::parse);
        let old_p = load_cached_pack_for_ref(&cache, &entry.pack_ref, entry.as_alias.as_deref())
            .ok()
            .map(|(p, _)| p);
        if let Some(ref op) = old_p {
            before_pack = Some(match before_pack {
                Some(acc) => acc.merge_rules(op),
                None => op.clone(),
            });
        }

        let discovered = client.list_versions(&parsed.base_url(), &parsed.repository)?;
        let cands: Vec<VersionCandidate> = discovered
            .into_iter()
            .filter_map(|d| {
                Some(VersionCandidate {
                    version: SemVer::parse(&d.version)?,
                    min_engine_version: SemVer::parse(&d.min_engine_version).unwrap_or(engine_ver),
                    format_version: d.format_version,
                    sha256: d.manifest_sha256,
                })
            })
            .collect();

        let sel = select_upgrade_candidate(cur_ver, &cands, engine_ver, 1, level);
        if let Some((blocked_v, req_eng)) = sel.newer_requires_engine {
            eprintln!(
                "note: newer {}:{blocked_v} available (requires fouine >= {req_eng})",
                parsed.repository
            );
        }
        if let Some(chosen) = sel.selected {
            let ver_str = chosen.version.to_string();
            let vk = match entry.public_key.as_deref() {
                Some(pk) => Some(parse_ed25519_public_key(pk)?),
                None => None,
            };
            let pulled = client.pull_rpack(
                &parsed.base_url(),
                &parsed.repository,
                &ver_str,
                Some(&chosen.sha256),
                vk.as_ref(),
                &cache,
            )?;
            let new_p = CompiledRulePack::from_bytes(&pulled.rpack_bytes)?;
            let expected_ns = parsed.expected_namespace(entry.as_alias.as_deref());
            validate_pack_namespaces(&new_p, expected_ns.as_deref())?;

            if let Some(ref op) = old_p {
                let diff = diff_packs(op, &new_p);
                print!("{}", diff.render_summary());
            }
            let new_pin = parsed.format_pinned(&chosen.version, &pulled.manifest_sha256);
            replacements.push((entry.pack_ref.clone(), new_pin));
            after_pack = Some(match after_pack {
                Some(acc) => acc.merge_rules(&new_p),
                None => new_p,
            });
        }
    }

    // 3. Optional warm-CAS codebase impact preview (`--impact <dir>`)!
    if let (Some(dir), Some(bp), Some(ap)) = (impact_dir, &before_pack, &after_pack) {
        let scan_cfg = ScanConfig {
            cache_dir: cas_dir.map(Path::to_path_buf),
            exclude_paths: cfg.scan.exclude_paths.clone(),
            ignores: cfg.ignore.clone(),
            ..Default::default()
        };
        let out_before = scan_directory(dir, bp, &scan_cfg)?;
        let out_after = scan_directory(dir, ap, &scan_cfg)?;
        let impact = diff_findings(&out_before.findings, &out_after.findings);
        print!("{}", impact.render());
    }

    if dry_run {
        println!("dry-run: {} not modified", cfg_file_path.display());
    } else if !replacements.is_empty() || bootstrap_default.is_some() {
        let next_yaml = rewrite_config_pins(
            existing_raw.as_deref(),
            &replacements,
            bootstrap_default.as_deref(),
        );
        fs::write(&cfg_file_path, next_yaml)?;
        println!("updated {}", cfg_file_path.display());
    } else {
        println!("all rulepacks already up to date");
    }

    Ok(())
}

/// `fouine rules diff [from] [to] [-p|--patch] [--impact <dir>]` (`ADR-014 §4.4`).
pub fn cmd_rules_diff(
    from_spec: &str,
    to_spec: &str,
    show_patch: bool,
    impact_dir: Option<&Path>,
    rpack_cache_dir: Option<&Path>,
    cas_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache = rulepack_cache(rpack_cache_dir);
    let from_pack = resolve_diff_pack(from_spec, &cache)?;
    let to_pack = resolve_diff_pack(to_spec, &cache)?;

    let diff = diff_packs(&from_pack, &to_pack);
    if show_patch {
        print!("{}", diff.render_patch());
    } else {
        print!("{}", diff.render_summary());
    }

    if let Some(dir) = impact_dir {
        let scan_cfg = ScanConfig {
            cache_dir: cas_dir.map(Path::to_path_buf),
            ..Default::default()
        };
        let out_before = scan_directory(dir, &from_pack, &scan_cfg)?;
        let out_after = scan_directory(dir, &to_pack, &scan_cfg)?;
        let impact = diff_findings(&out_before.findings, &out_after.findings);
        print!("{}", impact.render());
    }

    Ok(())
}

fn resolve_diff_pack(
    spec: &str,
    cache: &RulepackBlobCache,
) -> Result<CompiledRulePack, Box<dyn std::error::Error>> {
    if spec == "embedded" {
        return Ok(CompiledRulePack::embedded_default());
    }
    let path = Path::new(spec);
    if path.is_file() {
        return Ok(CompiledRulePack::from_bytes(&fs::read(path)?)?);
    }
    if path.is_dir() {
        let docs = collect_yaml_rules(path)?;
        let refs: Vec<(&str, &str)> = docs.iter().map(|(n, s)| (n.as_str(), s.as_str())).collect();
        return Ok(CompiledRulePack::compile_yaml_documents(&refs)?);
    }
    let (pack, _) = load_cached_pack_for_ref(cache, spec, None)?;
    Ok(pack)
}

/// Loads optional post-GA `RETIRED.yaml` / `RETIRED.yml` rule IDs from a rule directory (`ADR-016 §1.3`).
pub fn load_retired_ids_from_dir(
    dir: &Path,
) -> Result<Option<DetSet<String>>, fouine_rules::RuleCompileError> {
    for fname in ["RETIRED.yaml", "RETIRED.yml"] {
        let candidate = dir.join(fname);
        if candidate.is_file() {
            let raw =
                fs::read_to_string(&candidate).map_err(|e| fouine_rules::RuleCompileError {
                    code: fouine_core::DiagnosticCode::RuleUnsupportedOp,
                    source: candidate.display().to_string(),
                    message: format!("failed to read {}: {e}", candidate.display()),
                })?;
            return fouine_rules::parse_retired_rules_yaml(&candidate.display().to_string(), &raw)
                .map(Some);
        }
    }
    Ok(None)
}

/// `fouine rules show <RULE_ID>` (`ADR-014 §4.4`, `ADR-016 §6`).
pub fn cmd_rules_show(
    rule_id: &str,
    rpack: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let pack = match rpack {
        Some(p) => CompiledRulePack::from_bytes(&fs::read(p)?)?,
        None => CompiledRulePack::embedded_default(),
    };
    if let Some(rule) = pack.rules.iter().find(|r| r.id.as_str() == rule_id) {
        if rule.name == rule.id.as_str() || rule.name.is_empty() {
            println!(
                "Rule {} | severity: {:?} | CWE: {:?}",
                rule.id, rule.severity, rule.cwe_ids
            );
        } else {
            println!(
                "Rule {} ({}) | severity: {:?} | CWE: {:?}",
                rule.id, rule.name, rule.severity, rule.cwe_ids
            );
        }
    } else if let Some(secret) = pack.secret_rules.iter().find(|r| r.id == rule_id) {
        if secret.name == secret.id || secret.name.is_empty() {
            println!(
                "SecretRule {} | severity: {:?} | CWE: [CWE-{}]",
                secret.id, secret.severity, secret.cwe_id
            );
        } else {
            println!(
                "SecretRule {} ({}) | severity: {:?} | CWE: [CWE-{}]",
                secret.id, secret.name, secret.severity, secret.cwe_id
            );
        }
    } else {
        return Err(format!("rule `{rule_id}` not found in pack").into());
    }
    if let Some((path, yaml)) = pack.find_rule_yaml(rule_id) {
        println!("# Source: {path}\n{yaml}");
    }
    Ok(())
}

fn parse_signing_key_hex(raw: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
    let hex = raw.trim().strip_prefix("ed25519:").unwrap_or(raw.trim());
    if hex.len() != 64 {
        return Err("signing key must be 64 hex characters (32-byte Ed25519 seed)".into());
    }
    let mut bytes = [0u8; 32];
    for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or("invalid hex in signing key")?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or("invalid hex in signing key")?;
        bytes[i] = ((hi << 4) | lo) as u8;
    }
    Ok(SigningKey::from_bytes(&bytes))
}

/// Imports external Kingfisher rule YAML(s) into a compiled `SecretRulePack` YAML document.
pub fn cmd_rules_import_kingfisher(
    input: &Path,
    output: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    fn collect_yamls(
        path: &Path,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if path.is_file() {
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(ext, "yml" | "yaml") {
                out.push((path.display().to_string(), fs::read_to_string(path)?));
            }
            return Ok(());
        }
        if path.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            entries.sort();
            for entry in entries {
                collect_yamls(&entry, out)?;
            }
        }
        Ok(())
    }

    let mut raw_docs = Vec::new();
    collect_yamls(input, &mut raw_docs)?;
    let refs: Vec<(&str, &str)> = raw_docs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let existing_by_slug = if output.is_file()
        && let Ok(existing_raw) = fs::read_to_string(output)
    {
        fouine_rules::load_existing_secret_slug_map(&existing_raw)
    } else {
        std::collections::BTreeMap::new()
    };
    let mut start_ordinal_floor: u32 = 2;
    if let Some(parent) = output.parent() {
        for candidate_dir in [Some(parent), parent.parent()].into_iter().flatten() {
            if let Ok(Some(retired)) = load_retired_ids_from_dir(candidate_dir) {
                for id in retired {
                    if let Some(rest) = id.strip_prefix("H-SEC-")
                        && let Ok(n) = rest.parse::<u32>()
                    {
                        start_ordinal_floor = start_ordinal_floor.max(n.saturating_add(1));
                    }
                }
            }
        }
    }
    let existing_opt = (!existing_by_slug.is_empty()).then_some(&existing_by_slug);
    let (rules, report) = fouine_rules::import_kingfisher_yaml_with_existing(
        &refs,
        existing_opt,
        start_ordinal_floor,
    )?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    use std::fmt::Write as _;
    let mut yaml = String::from(
        "# Generated by `fouine rules import-kingfisher`\n\
         # SPDX-License-Identifier: Apache-2.0\n\
         apiVersion: fouine.hibou.dev/v1\n\
         kind: SecretRulePack\n\
         rules:\n",
    );
    for rule in &rules {
        let _ = writeln!(yaml, "  - id: {}", serde_json::to_string(&rule.id)?);
        let _ = writeln!(yaml, "    name: {}", serde_json::to_string(&rule.name)?);
        let _ = writeln!(
            yaml,
            "    message: {}",
            serde_json::to_string(&rule.message)?
        );
        let _ = writeln!(
            yaml,
            "    pattern: {}",
            serde_json::to_string(&rule.pattern)?
        );
        if let Some(group) = rule.secret_group {
            let _ = writeln!(yaml, "    secret_group: {group}");
        }
        if let Some(ref pp) = rule.path_pattern {
            let _ = writeln!(yaml, "    path_pattern: {}", serde_json::to_string(pp)?);
        }
        if rule.min_entropy_milli > 0 {
            let _ = writeln!(yaml, "    min_entropy_milli: {}", rule.min_entropy_milli);
        }
        if rule.min_digits > 0 {
            let _ = writeln!(yaml, "    min_digits: {}", rule.min_digits);
        }
        if rule.min_uppercase > 0 {
            let _ = writeln!(yaml, "    min_uppercase: {}", rule.min_uppercase);
        }
        if rule.min_lowercase > 0 {
            let _ = writeln!(yaml, "    min_lowercase: {}", rule.min_lowercase);
        }
        if !rule.ignore_if_contains.is_empty() {
            let _ = writeln!(
                yaml,
                "    ignore_if_contains: {}",
                serde_json::to_string(&rule.ignore_if_contains)?
            );
        }
        let sev = match rule.severity {
            fouine_taint::FindingSeverity::Error => "error",
            fouine_taint::FindingSeverity::Warning => "warning",
            fouine_taint::FindingSeverity::Note => "note",
        };
        let _ = writeln!(yaml, "    severity: {sev}");
        let _ = writeln!(
            yaml,
            "    confidence: {}",
            serde_json::to_string(&rule.confidence)?
        );
        let _ = writeln!(yaml, "    cwe_id: {}", rule.cwe_id);
        if !rule.keywords.is_empty() {
            let _ = writeln!(
                yaml,
                "    keywords: {}",
                serde_json::to_string(&rule.keywords)?
            );
        }
        if !rule.references.is_empty() {
            let _ = writeln!(
                yaml,
                "    references: {}",
                serde_json::to_string(&rule.references)?
            );
        }
    }
    fs::write(output, yaml)?;
    println!(
        "{}",
        serde_json::json!({
            "imported": report.imported,
            "skippedUnsupportedRegex": report.skipped_unsupported_regex,
            "failedValidation": report.failed_validation,
            "output": output.display().to_string(),
        })
    );
    Ok(())
}
