#![forbid(unsafe_code)]

//! Repository configuration (`.fouine.yaml` / `.fouine/config.yaml`), SemVer upgrade selection,
//! forge-agnostic OCI pack references, glob path matching, and auditable `ignore:` handling
//! (`ADR-014 §4.1–§4.6`, `ADR-010 §2.4`).

use std::fmt;

use serde::{Deserialize, Serialize};

use fouine_core::{DetSet, DiagnosticCode, OFFICIAL_DOMAINS, RuleId};
use fouine_ir::LanguageId;
use fouine_taint::{Finding, FindingSeverity, InSourceSuppression};

use crate::{CompiledRulePack, RuleCompileError};

pub const DEFAULT_OCI_REGISTRY: &str = "ghcr.io";
pub const DEFAULT_OCI_REPO: &str = "hibouhq/fouine-rules";

/// Compare precedence exactly as pack admission does. OCI release tags
/// cannot contain build metadata, and engine build metadata has no precedence.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemVer(semver::Version);

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut v = semver::Version::parse(raw).ok()?;
        v.build = semver::BuildMetadata::EMPTY;
        Some(Self(v))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UpgradeLevel {
    #[default]
    Major,
    Minor,
    Patch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionCandidate {
    pub version: SemVer,
    pub min_engine_version: SemVer,
    pub format_version: u32,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeSelection {
    pub selected: Option<VersionCandidate>,
    pub newer_requires_engine: Option<(SemVer, SemVer)>,
}

/// Selects the highest compatible SemVer candidate under `UpgradeLevel` (`ADR-014 §4.4`):
/// - `Major` (default): highest SemVer compatible with `engine_version` (`min_engine_version <= engine_version`)
/// - `Minor`: highest `current.major.*.*` compatible with `engine_version`
/// - `Patch`: highest `current.major.current.minor.*` compatible with `engine_version`
pub fn select_upgrade_candidate(
    current: Option<SemVer>,
    candidates: &[VersionCandidate],
    engine_version: SemVer,
    supported_format_version: u32,
    level: UpgradeLevel,
) -> UpgradeSelection {
    let mut best_compatible: Option<VersionCandidate> = None;
    let mut best_blocked: Option<(SemVer, SemVer)> = None;

    for cand in candidates {
        // Automatic upgrades follow stable releases. Explicit pins can
        // still select prereleases, which retain their exact precedence.
        if !cand.version.0.pre.is_empty() {
            continue;
        }
        let within_level = match (current.as_ref(), level) {
            (None, _) | (_, UpgradeLevel::Major) => true,
            (Some(cur), UpgradeLevel::Minor) => cand.version.0.major == cur.0.major,
            (Some(cur), UpgradeLevel::Patch) => {
                cand.version.0.major == cur.0.major && cand.version.0.minor == cur.0.minor
            }
        };
        if !within_level
            || cand.format_version < supported_format_version
            || current.as_ref().is_some_and(|cur| &cand.version < cur)
        {
            continue;
        }

        let compatible = cand.format_version == supported_format_version
            && cand.min_engine_version <= engine_version;
        if compatible {
            if best_compatible
                .as_ref()
                .is_none_or(|b| cand.version > b.version)
            {
                best_compatible = Some(cand.clone());
            }
        } else if best_blocked.as_ref().is_none_or(|(v, _)| &cand.version > v) {
            best_blocked = Some((cand.version.clone(), cand.min_engine_version.clone()));
        }
    }

    let newer_requires_engine = match (&best_compatible, best_blocked) {
        (Some(sel), Some((bv, req_eng))) if bv > sel.version => Some((bv, req_eng)),
        (None, Some((bv, req_eng))) => Some((bv, req_eng)),
        _ => None,
    };

    UpgradeSelection {
        selected: best_compatible,
        newer_requires_engine,
    }
}

/// Parsed OCI Distribution v2 rulepack reference (`<host>/<repo>[:<tag>][@sha256:<64-hex>]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciPackRef {
    pub host: String,
    pub repository: String,
    pub tag: Option<String>,
    pub sha256: Option<String>,
    /// True when targeting `http://` localhost/test registries; defaults to HTTPS.
    pub insecure_http: bool,
}

impl OciPackRef {
    /// Parses either a bare SemVer pin (`"1.3.0@sha256:..."`, `"1.2"`, `"latest"`) targeting
    /// `ghcr.io/hibouhq/fouine-rules`, or a full OCI ref across GitHub GHCR, GitLab, Codeberg,
    /// self-hosted Forgejo, Artifactory, or Harbor (`ADR-014 §4.1–§4.2`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty OCI rulepack reference".into());
        }
        let (insecure_http, without_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("https://") {
            (false, rest)
        } else if let Some(rest) = trimmed.strip_prefix("oci://") {
            (false, rest)
        } else {
            (false, trimmed)
        };

        if without_scheme.contains('?') || without_scheme.contains('#') {
            return Err(format!(
                "OCI rulepack reference `{raw}` must not contain query or fragment"
            ));
        }

        // Split optional `@sha256:<64-hex>`
        let (before_digest, sha256) = match without_scheme.split_once('@') {
            Some((left, dig)) => {
                let hex = dig.strip_prefix("sha256:").ok_or_else(|| {
                    format!("OCI digest `{dig}` must use `sha256:<64-hex>` format")
                })?;
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "OCI sha256 digest `{hex}` must be 64 hexadecimal characters"
                    ));
                }
                (left, Some(hex.to_ascii_lowercase()))
            }
            None => (without_scheme, None),
        };

        // Bare SemVer / tag shorthand (no `/`) targets `ghcr.io/hibouhq/fouine-rules`!
        if !before_digest.contains('/') {
            let tag = if before_digest.is_empty() {
                None
            } else {
                Some(before_digest.to_string())
            };
            return Ok(Self {
                host: DEFAULT_OCI_REGISTRY.into(),
                repository: DEFAULT_OCI_REPO.into(),
                tag,
                sha256,
                insecure_http: false,
            });
        }

        let (host_raw, repo_and_tag) = before_digest
            .split_once('/')
            .ok_or_else(|| format!("OCI reference `{raw}` missing repository path"))?;
        if host_raw.is_empty() || host_raw.contains('@') {
            return Err(format!("invalid OCI registry host `{host_raw}`"));
        }
        let host = host_raw.to_ascii_lowercase();

        let (repo, tag) = match repo_and_tag.rsplit_once(':') {
            Some((r, t)) if !t.contains('/') => (r, Some(t.to_string())),
            _ => (repo_and_tag, None),
        };

        if repo.is_empty()
            || repo
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\'))
        {
            return Err(format!("invalid OCI repository path `{repo}`"));
        }

        Ok(Self {
            host,
            repository: repo.to_string(),
            tag,
            sha256,
            insecure_http,
        })
    }

    pub fn is_official_default(&self) -> bool {
        self.host == DEFAULT_OCI_REGISTRY && self.repository == DEFAULT_OCI_REPO
    }

    /// Forge-agnostic tenant owner boundary (`ADR-014 §4.2`):
    /// `None` for official `ghcr.io/hibouhq/fouine-rules` (un-slashed IDs),
    /// otherwise `as_alias` if provided, else the first path segment (`<owner>` / `<group>`).
    pub fn expected_namespace(&self, as_alias: Option<&str>) -> Option<String> {
        if self.is_official_default() && as_alias.is_none() {
            return None;
        }
        if let Some(alias) = as_alias
            && !alias.trim().is_empty()
        {
            return Some(alias.trim().to_string());
        }
        self.repository.split('/').next().map(String::from)
    }

    pub fn base_url(&self) -> String {
        let scheme = if self.insecure_http { "http" } else { "https" };
        format!("{scheme}://{}", self.host)
    }

    pub fn format_pinned(&self, version: &SemVer, sha256: &str) -> String {
        if self.is_official_default() {
            format!("{version}@sha256:{sha256}")
        } else {
            format!(
                "{}/{}:{version}@sha256:{sha256}",
                self.host, self.repository
            )
        }
    }

    pub fn display_ref(&self) -> String {
        let mut s = format!("{}/{}", self.host, self.repository);
        if let Some(ref t) = self.tag {
            s.push(':');
            s.push_str(t);
        }
        if let Some(ref d) = self.sha256 {
            s.push_str("@sha256:");
            s.push_str(d);
        }
        s
    }
}

fn self_domain_prefixes(domain: &str) -> &'static [&'static str] {
    match domain {
        "JAVA" => &["java-"],
        "GO" => &["go-"],
        "RUST" => &["rust-", "rs-"],
        "TS" => &["ts-", "js-", "typescript-", "javascript-"],
        "PY" => &["py-", "python-"],
        "CS" => &["cs-", "csharp-"],
        "KT" => &["kt-", "kotlin-"],
        "PHP" => &["php-"],
        "CPP" => &["cpp-", "c-"],
        "RB" => &["rb-", "ruby-"],
        "SH" => &["sh-", "shell-", "bash-"],
        "K8S" => &["k8s-", "kubernetes-", "helm-"],
        "CFN" => &["cfn-", "cloudformation-"],
        "ARM" => &["arm-"],
        "ANS" => &["ans-", "ansible-"],
        "OAS" => &["oas-", "openapi-"],
        "GHA" => &["gha-", "github-actions-", "github-workflow-"],
        "GLCI" => &["glci-", "gitlab-", "gitlab-ci-"],
        "TF" => &["tf-", "terraform-", "hcl-"],
        "DOCKER" => &["docker-", "dockerfile-"],
        "SEC" => &["sec-", "secret-", "secrets-"],
        "META" => &["meta-"],
        _ => &[],
    }
}

fn language_matches_domain(domain: &str, langs: &[LanguageId]) -> bool {
    if langs.is_empty() {
        return false;
    }
    match domain {
        "JAVA" => langs == [LanguageId::Java],
        "GO" => langs == [LanguageId::Go],
        "RUST" => langs == [LanguageId::Rust],
        "TS" => langs == [LanguageId::TypeScript],
        "PY" => langs == [LanguageId::Python],
        "CS" => langs == [LanguageId::CSharp],
        "KT" => langs == [LanguageId::Kotlin],
        "PHP" => langs == [LanguageId::Php],
        "CPP" => langs
            .iter()
            .all(|l| matches!(l, LanguageId::Cpp | LanguageId::C)),
        "RB" => langs == [LanguageId::Ruby],
        "SH" => {
            langs.contains(&LanguageId::Shell)
                && langs.iter().all(|l| {
                    matches!(
                        l,
                        LanguageId::Shell | LanguageId::Dockerfile | LanguageId::Kubernetes
                    )
                })
        }
        "K8S" => langs
            .iter()
            .all(|l| matches!(l, LanguageId::Kubernetes | LanguageId::Helm)),
        "TF" => langs == [LanguageId::Terraform],
        "CFN" | "ARM" => langs == [LanguageId::Terraform],
        "ANS" | "OAS" | "GHA" | "GLCI" => langs == [LanguageId::Kubernetes],
        "DOCKER" => langs == [LanguageId::Dockerfile],
        "META" => !langs.contains(&LanguageId::Unknown),
        _ => false,
    }
}

fn is_valid_kebab_slug(name: &str) -> bool {
    if !(3..=64).contains(&name.len()) {
        return false;
    }
    let b = name.as_bytes();
    if !b[0].is_ascii_lowercase() && !b[0].is_ascii_digit() {
        return false;
    }
    if !b[b.len() - 1].is_ascii_lowercase() && !b[b.len() - 1].is_ascii_digit() {
        return false;
    }
    !name.contains("--")
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn is_valid_external_id(id: &str) -> bool {
    let Some((owner, rest)) = id.split_once('/') else {
        return false;
    };
    if owner.is_empty() || rest.is_empty() || id.contains(':') {
        return false;
    }
    let owner_ok = owner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let rest_ok = rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    owner_ok && rest_ok
}

fn validate_official_name(
    domain: &str,
    name: &str,
    id: &str,
    source: &str,
) -> Result<(), RuleCompileError> {
    if !is_valid_kebab_slug(name) {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidName,
            source: source.to_string(),
            message: format!(
                "official rule `{id}` has invalid name `{name}`: must be 3..=64 char lowercase kebab-case"
            ),
        });
    }
    if self_domain_prefixes(domain)
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidName,
            source: source.to_string(),
            message: format!(
                "official rule `{id}` name `{name}` must not repeat its own `{domain}` domain prefix"
            ),
        });
    }
    if domain == "SEC"
        && (name.starts_with("betterleaks-")
            || name.starts_with("kingfisher-")
            || name.starts_with("veles-"))
    {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidName,
            source: source.to_string(),
            message: format!(
                "official secret rule `{id}` name `{name}` must not leak upstream vendor prefixes"
            ),
        });
    }
    for tok in name.split('-') {
        let is_cwe_tok = tok == "cwe"
            || (tok.starts_with("cwe")
                && tok.len() > 3
                && tok[3..].bytes().all(|b| b.is_ascii_digit()));
        if is_cwe_tok
            || matches!(
                tok,
                "cst"
                    | "taint"
                    | "typestate"
                    | "ast"
                    | "flowir"
                    | "searchrule"
                    | "taintrule"
                    | "graphrule"
            )
        {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleInvalidName,
                source: source.to_string(),
                message: format!(
                    "official rule `{id}` name `{name}` must not embed CWE or engine-mode token `{tok}`"
                ),
            });
        }
    }
    Ok(())
}

/// Validates rule IDs, namespaces, domain bindings, and naming rules (`ADR-014 §4.2`, `ADR-016 §1–§3, §7`):
/// - `expected_ns == None` (official `hibouhq/fouine-rules`): enforces `H-<DOMAIN>-<NNN>` grammar,
///   active `<DOMAIN>` registry, domain<->language parity, and kebab-case domain-free `name` slugs across
///   both `pack.rules` and `pack.secret_rules`.
/// - `expected_ns == Some(ns)` (external OCI pack): enforces `<ns>/` anti-spoofing prefix and valid characters
///   with zero `:`.
pub fn validate_pack_namespaces(
    pack: &CompiledRulePack,
    expected_ns: Option<&str>,
) -> Result<(), RuleCompileError> {
    validate_pack_namespaces_with_retired(pack, expected_ns, None)
}

/// Same as `validate_pack_namespaces`, additionally rejecting any `id` present in `retired_ids`.
pub fn validate_pack_namespaces_with_retired(
    pack: &CompiledRulePack,
    expected_ns: Option<&str>,
    retired_ids: Option<&DetSet<String>>,
) -> Result<(), RuleCompileError> {
    let mut seen_ids: DetSet<&str> = DetSet::new();
    let mut seen_names: DetSet<(&str, &str)> = DetSet::new();

    match expected_ns {
        None => {
            for rule in &pack.rules {
                let id = rule.id.as_str();
                if retired_ids.is_some_and(|r| r.contains(id)) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleRetiredId,
                        source: pack.bundle_version.clone(),
                        message: format!("official rule `{id}` reuses a retired rule ID"),
                    });
                }
                if !seen_ids.insert(id) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDuplicateId,
                        source: pack.bundle_version.clone(),
                        message: format!("duplicate official rule ID `{id}`"),
                    });
                }
                let Some(domain) = RuleId::hibou_domain(id) else {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidId,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official rule `{id}` must match `H-<DOMAIN>-<NNN>` (3-4 digits, non-zero)"
                        ),
                    });
                };
                if !OFFICIAL_DOMAINS.contains(&domain) || domain == "SEC" {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidId,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official rule `{id}` uses unregistered or mismatched domain `{domain}`"
                        ),
                    });
                }
                if !language_matches_domain(domain, &rule.languages) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDomainMismatch,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official rule `{id}` domain `{domain}` does not match languages {:?}",
                            rule.languages
                        ),
                    });
                }
                validate_official_name(domain, &rule.name, id, &pack.bundle_version)?;
                if rule.message.trim().is_empty() {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidName,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official secret rule `{id}` must declare a non-empty `message` prose description"
                        ),
                    });
                }
                if !seen_names.insert((domain, rule.name.as_str())) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDuplicateName,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "duplicate official rule name `{}` in domain `{domain}`",
                            rule.name
                        ),
                    });
                }
            }
            for rule in &pack.secret_rules {
                let id = rule.id.as_str();
                if retired_ids.is_some_and(|r| r.contains(id)) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleRetiredId,
                        source: pack.bundle_version.clone(),
                        message: format!("official secret rule `{id}` reuses a retired rule ID"),
                    });
                }
                if !seen_ids.insert(id) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDuplicateId,
                        source: pack.bundle_version.clone(),
                        message: format!("duplicate official secret rule ID `{id}`"),
                    });
                }
                let Some(domain) = RuleId::hibou_domain(id) else {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidId,
                        source: pack.bundle_version.clone(),
                        message: format!("official secret rule `{id}` must match `H-SEC-<NNN>`"),
                    });
                };
                if domain != "SEC" {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDomainMismatch,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "secret rule `{id}` must use domain `SEC`, got `{domain}`"
                        ),
                    });
                }
                validate_official_name(domain, &rule.name, id, &pack.bundle_version)?;
                if rule.message.trim().is_empty() {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidName,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official secret rule `{id}` must declare a non-empty `message` prose description"
                        ),
                    });
                }
                if !seen_names.insert((domain, rule.name.as_str())) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDuplicateName,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "duplicate official secret rule name `{}` in domain `SEC`",
                            rule.name
                        ),
                    });
                }
            }
        }
        Some(ns) => {
            let prefix = format!("{ns}/");
            for id in pack
                .rules
                .iter()
                .map(|r| r.id.as_str())
                .chain(pack.secret_rules.iter().map(|r| r.id.as_str()))
            {
                if !seen_ids.insert(id) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleDuplicateId,
                        source: pack.bundle_version.clone(),
                        message: format!("duplicate external rule ID `{id}`"),
                    });
                }
                if !id.starts_with(&prefix) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleNamespaceMismatch,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "external rule `{id}` does not match expected owner namespace `{ns}/` (anti-spoofing check; use `as:` alias for bucketed private registries)"
                        ),
                    });
                }
                if !is_valid_external_id(id) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleInvalidId,
                        source: pack.bundle_version.clone(),
                        message: format!("external rule `{id}` contains invalid characters or ':'"),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Parses an optional post-GA `RETIRED.yaml` (`kind: RetiredRules`) manifest (`ADR-016 §1.3, §7`).
pub fn parse_retired_rules_yaml(
    source_label: &str,
    raw: &str,
) -> Result<DetSet<String>, RuleCompileError> {
    let val: serde_json::Value = serde_saphyr::from_str(raw).map_err(|e| RuleCompileError {
        code: DiagnosticCode::RuleUnsupportedOp,
        source: source_label.to_string(),
        message: format!("invalid RETIRED.yaml YAML: {e}"),
    })?;
    if let Some(kind) = val.get("kind").and_then(|v| v.as_str())
        && kind != "RetiredRules"
    {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: source_label.to_string(),
            message: format!("expected `kind: RetiredRules`, got `{kind}`"),
        });
    }
    let list = val
        .get("retired")
        .or_else(|| val.get("rules"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: source_label.to_string(),
            message: "RetiredRules must contain a `retired: [...]` or `rules: [...]` list".into(),
        })?;
    let mut out = DetSet::new();
    for entry in list {
        let Some(id) = entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleInvalidId,
                source: source_label.to_string(),
                message: "RetiredRules entry missing non-empty string `id`".into(),
            });
        };
        if !out.insert(id.to_string()) {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleDuplicateId,
                source: source_label.to_string(),
                message: format!("duplicate retired rule ID `{id}` in RETIRED.yaml"),
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `.fouine.yaml` / `.fouine/config.yaml` Repository Configuration (`ADR-014 §4.2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum DefaultRulesSpec {
    #[default]
    Embedded,
    Disabled,
    Pinned(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackConfigEntry {
    pub pack_ref: String,
    pub as_alias: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RulesConfig {
    pub default: DefaultRulesSpec,
    pub packs: Vec<PackConfigEntry>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScanSettings {
    pub fail_on_severity: Option<String>,
    pub exclude_paths: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IgnoreEntry {
    pub id: String,
    pub reason: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_from: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreAuditKind {
    IncompleteImported,
    Expired,
    Unmapped,
    Ambiguous,
}

impl IgnoreAuditKind {
    pub fn descriptor_id(&self) -> &'static str {
        match self {
            Self::IncompleteImported => "fouine.info.ignore_unreviewed",
            Self::Expired => "fouine.info.ignore_expired",
            Self::Unmapped => "fouine.info.ignore_unmapped",
            Self::Ambiguous => "fouine.info.ignore_ambiguous",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct IgnoreAuditNotice {
    pub kind: IgnoreAuditKind,
    pub rule_id: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RepoConfig {
    pub rules: RulesConfig,
    pub scan: ScanSettings,
    pub ignore: Vec<IgnoreEntry>,
}

impl RepoConfig {
    pub fn parse_yaml(src: &str) -> Result<Self, String> {
        let val: serde_json::Value =
            serde_saphyr::from_str(src).map_err(|e| format!("invalid .fouine.yaml: {e}"))?;

        if let Some(api) = val.get("apiVersion").and_then(|v| v.as_str())
            && api != "fouine.hibou.dev/v1"
        {
            return Err(format!("unsupported .fouine.yaml apiVersion `{api}`"));
        }
        if let Some(kind) = val.get("kind").and_then(|v| v.as_str())
            && kind != "Config"
        {
            return Err(format!(
                "expected `kind: Config` in .fouine.yaml, got `{kind}`"
            ));
        }

        let mut rules = RulesConfig::default();
        if let Some(r) = val.get("rules") {
            if let Some(def) = r.get("default") {
                rules.default = match def {
                    serde_json::Value::Bool(true) | serde_json::Value::Null => {
                        DefaultRulesSpec::Embedded
                    }
                    serde_json::Value::Bool(false) => DefaultRulesSpec::Disabled,
                    serde_json::Value::String(s) => {
                        let trimmed = s.trim();
                        if trimmed == "embedded" || trimmed.is_empty() {
                            DefaultRulesSpec::Embedded
                        } else {
                            // Validate OCI ref syntax eagerly.
                            let _ = OciPackRef::parse(trimmed)?;
                            DefaultRulesSpec::Pinned(trimmed.to_string())
                        }
                    }
                    other => {
                        return Err(format!(
                            "rules.default must be bool or pinned version string, got `{other}`"
                        ));
                    }
                };
            }
            if let Some(packs) = r.get("packs").and_then(|v| v.as_array()) {
                for item in packs {
                    match item {
                        serde_json::Value::String(s) => {
                            let _ = OciPackRef::parse(s)?;
                            rules.packs.push(PackConfigEntry {
                                pack_ref: s.trim().to_string(),
                                as_alias: None,
                                public_key: None,
                            });
                        }
                        serde_json::Value::Object(map) => {
                            let pack_ref = map
                                .get("ref")
                                .and_then(|v| v.as_str())
                                .ok_or("rules.packs object entry missing required `ref`")?
                                .trim()
                                .to_string();
                            let _ = OciPackRef::parse(&pack_ref)?;
                            let as_alias = map
                                .get("as")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string());
                            let public_key = map
                                .get("publicKey")
                                .or_else(|| map.get("public_key"))
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string());
                            rules.packs.push(PackConfigEntry {
                                pack_ref,
                                as_alias,
                                public_key,
                            });
                        }
                        other => {
                            return Err(format!(
                                "rules.packs entries must be string or object, got `{other}`"
                            ));
                        }
                    }
                }
            }
        }

        let mut scan = ScanSettings::default();
        if let Some(sc) = val.get("scan") {
            if let Some(sev) = sc
                .get("failOnSeverity")
                .or_else(|| sc.get("fail_on_severity"))
                .and_then(|v| v.as_str())
            {
                let norm = sev.trim().to_ascii_lowercase();
                if !matches!(norm.as_str(), "error" | "warning" | "note" | "never") {
                    return Err(format!(
                        "invalid scan.failOnSeverity `{sev}`: expected error | warning | note | never"
                    ));
                }
                scan.fail_on_severity = Some(norm);
            }
            if let Some(excl) = sc
                .get("excludePaths")
                .or_else(|| sc.get("exclude_paths"))
                .and_then(|v| v.as_array())
            {
                for p in excl {
                    if let Some(s) = p.as_str() {
                        scan.exclude_paths.push(s.to_string());
                    }
                }
            }
        }

        let mut ignore = Vec::new();
        if let Some(arr) = val.get("ignore").and_then(|v| v.as_array()) {
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("ignore entry missing non-empty `id`")?
                    .to_string();
                let reason = item
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "ignore entry for `{id}` is missing mandatory non-empty `reason` (ADR-014 §4.2)"
                        )
                    })?
                    .to_string();
                let paths = item
                    .get("paths")
                    .and_then(|v| v.as_array())
                    .map(|ps| {
                        ps.iter()
                            .filter_map(|p| p.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let expires = match item.get("expires").and_then(|v| v.as_str()) {
                    Some(exp) => {
                        let exp = exp.trim();
                        if !is_valid_iso_date(exp) {
                            return Err(format!(
                                "ignore entry for `{id}` has invalid expires `{exp}` (expected YYYY-MM-DD)"
                            ));
                        }
                        Some(exp.to_string())
                    }
                    None => None,
                };
                let reviewer = item
                    .get("reviewer")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let imported_from = item
                    .get("importedFrom")
                    .or_else(|| item.get("imported_from"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ignore.push(IgnoreEntry {
                    id,
                    reason,
                    paths,
                    expires,
                    reviewer,
                    imported_from,
                });
            }
        }

        Ok(Self {
            rules,
            scan,
            ignore,
        })
    }

    pub fn severity_threshold(&self) -> Option<FindingSeverity> {
        match self.scan.fail_on_severity.as_deref() {
            Some("error") => Some(FindingSeverity::Error),
            Some("warning") => Some(FindingSeverity::Warning),
            Some("note") => Some(FindingSeverity::Note),
            _ => None,
        }
    }
}

pub fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

pub use fouine_core::glob_matches;

fn is_catch_all_ignore_glob(glob: &str) -> bool {
    matches!(glob.trim(), "*" | "**" | "**/*" | "./**" | "./**/*")
}

/// Applies `.fouine.yaml` `ignore:` entries to findings, emitting SARIF `"kind": "external"`
/// suppressions with mandatory justification (`ADR-010 §2.4`, `ADR-014 §4.2`).
pub fn apply_repo_ignores(
    findings: &mut [Finding],
    ignores: &[IgnoreEntry],
    reference_date: Option<&str>,
) {
    let _ = apply_repo_ignores_audited(findings, ignores, reference_date, None);
}

/// Applies `.fouine.yaml` `ignore:` entries with full governance checks for imported,
/// expired, unmapped, and ambiguous entries, returning audit notices without suppressing
/// any finding that lacks an unambiguous, reviewed, valid ignore entry.
pub fn apply_repo_ignores_audited(
    findings: &mut [Finding],
    ignores: &[IgnoreEntry],
    reference_date: Option<&str>,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<IgnoreAuditNotice> {
    if ignores.is_empty() {
        return Vec::new();
    }
    let mut notices = Vec::new();
    let mut eligible: Vec<&IgnoreEntry> = Vec::new();

    for ig in ignores {
        if known_rule_ids.is_some_and(|known| !known.contains(&ig.id)) {
            notices.push(IgnoreAuditNotice {
                kind: IgnoreAuditKind::Unmapped,
                rule_id: ig.id.clone(),
                detail: format!("Ignore entry references unmapped rule `{}`", ig.id),
            });
            continue;
        }
        if let (Some(exp), Some(today)) = (ig.expires.as_deref(), reference_date)
            && exp < today
        {
            notices.push(IgnoreAuditNotice {
                kind: IgnoreAuditKind::Expired,
                rule_id: ig.id.clone(),
                detail: format!(
                    "Ignore entry for `{}` expired on {exp} (reference date {today})",
                    ig.id
                ),
            });
            continue;
        }
        if let Some(ref origin) = ig.imported_from {
            let mut missing = Vec::new();
            if ig.reason.trim().is_empty() {
                missing.push("reason");
            }
            if ig.reviewer.as_deref().is_none_or(|r| r.trim().is_empty()) {
                missing.push("reviewer");
            }
            if ig.expires.is_none() {
                missing.push("expires");
            }
            if ig.paths.is_empty() || ig.paths.iter().any(|p| is_catch_all_ignore_glob(p)) {
                missing.push("scoped paths");
            }
            if !missing.is_empty() {
                notices.push(IgnoreAuditNotice {
                    kind: IgnoreAuditKind::IncompleteImported,
                    rule_id: ig.id.clone(),
                    detail: format!(
                        "Imported ignore for `{}` (from `{origin}`) is missing {}; finding not suppressed",
                        ig.id,
                        missing.join(", ")
                    ),
                });
                continue;
            }
        }
        eligible.push(ig);
    }

    for finding in findings.iter_mut() {
        if finding.suppression.is_some() {
            continue;
        }
        let matching: Vec<&IgnoreEntry> = eligible
            .iter()
            .copied()
            .filter(|ig| {
                ig.id == finding.rule_id.as_str()
                    && (ig.paths.is_empty()
                        || ig
                            .paths
                            .iter()
                            .any(|glob| glob_matches(glob, finding.path.as_str())))
            })
            .collect();
        match matching.as_slice() {
            [only] => {
                finding.suppression = Some(InSourceSuppression::external(only.reason.clone()));
            }
            [_, _, ..] => {
                notices.push(IgnoreAuditNotice {
                    kind: IgnoreAuditKind::Ambiguous,
                    rule_id: finding.rule_id.as_str().to_string(),
                    detail: format!(
                        "Multiple ignore entries match `{}` at `{}`; finding not suppressed",
                        finding.rule_id.as_str(),
                        finding.path.as_str()
                    ),
                });
            }
            [] => {}
        }
    }

    notices.sort();
    notices.dedup();
    notices
}

/// Rewrites pinned OCI refs inside `.fouine.yaml` in place while preserving user comments
/// and unrelated keys (`fouine rules upgrade`, `ADR-014 §4.4`).
pub fn rewrite_config_pins(
    existing_yaml: Option<&str>,
    replacements: &[(String, String)],
    bootstrap_default_pin: Option<&str>,
) -> String {
    let Some(raw) = existing_yaml else {
        let def_val = bootstrap_default_pin.unwrap_or("true");
        return format!(
            "apiVersion: fouine.hibou.dev/v1\nkind: Config\n\nrules:\n  default: \"{def_val}\"\n"
        );
    };

    let mut updated = raw.to_string();
    for (old_pin, new_pin) in replacements {
        if !old_pin.is_empty() && old_pin != new_pin {
            updated = updated.replace(old_pin, new_pin);
        }
    }

    if let Some(pin) = bootstrap_default_pin {
        if updated.contains("default: true") {
            updated = updated.replacen("default: true", &format!("default: \"{pin}\""), 1);
        } else if updated.contains("default: embedded") {
            updated = updated.replacen("default: embedded", &format!("default: \"{pin}\""), 1);
        } else if updated.contains("rules:") && !updated.contains("default:") {
            updated = updated.replacen("rules:\n", &format!("rules:\n  default: \"{pin}\"\n"), 1);
        } else if !updated.contains("rules:") {
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(&format!("\nrules:\n  default: \"{pin}\"\n"));
        }
    }

    updated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fouine_yaml_and_validates_ignore_reason_and_expiry() {
        let yaml = r#"
apiVersion: fouine.hibou.dev/v1
kind: Config
rules:
  default: "1.3.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  packs:
    - ghcr.io/trailofbits/fouine-crypto:0.3.0@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
    - codeberg.org/eurosec/gdpr-sast:0.2.0@sha256:1111111111111111111111111111111111111111111111111111111111111111
    - ref: artifactory.corp.internal/sec-oci/acme-rules:0.4.1@sha256:2222222222222222222222222222222222222222222222222222222222222222
      as: acme
      publicKey: "ed25519:deadbeef"
scan:
  failOnSeverity: error
  excludePaths:
    - "vendor/**"
    - "**/testdata/**"
ignore:
  - id: H-JAVA-011
    reason: "non-crypto legacy cache key"
    paths: ["src/legacy/**"]
    expires: "2027-06-01"
"#;
        let cfg = RepoConfig::parse_yaml(yaml).unwrap();
        assert!(matches!(cfg.rules.default, DefaultRulesSpec::Pinned(_)));
        assert_eq!(cfg.rules.packs.len(), 3);
        assert_eq!(cfg.rules.packs[2].as_alias.as_deref(), Some("acme"));
        assert_eq!(cfg.ignore.len(), 1);
        assert!(glob_matches("src/legacy/**", "src/legacy/sub/Cache.java"));
        assert!(!glob_matches("src/legacy/**", "src/main/App.java"));
        assert!(glob_matches("**/testdata/**", "a/b/testdata/x.go"));
        assert!(!glob_matches("**/testdata/**", "mytestdata/x.go"));
        assert!(!glob_matches("a/**/b.go", "a/cb.go"));

        let missing_reason = "apiVersion: fouine.hibou.dev/v1\nkind: Config\nignore:\n  - id: H-JAVA-011\n    reason: \"   \"\n";
        assert!(RepoConfig::parse_yaml(missing_reason).is_err());
    }

    #[test]
    fn upgrade_selection_respects_major_minor_patch_and_engine_floor() {
        let mk = |v: &str, eng: &str| VersionCandidate {
            version: SemVer::parse(v).unwrap(),
            min_engine_version: SemVer::parse(eng).unwrap(),
            format_version: crate::RPACK_FORMAT,
            sha256: "a".repeat(64),
        };
        let cands = vec![
            VersionCandidate {
                format_version: 1,
                ..mk("4.0.0", "0.1.0")
            },
            mk("1.2.1", "0.1.0"),
            mk("1.2.4", "0.1.0"),
            mk("1.3.0", "0.1.0"),
            mk("2.0.0", "0.1.0"),
            mk("3.0.0", "0.5.0"),
        ];
        let cur = Some(SemVer::parse("1.2.1").unwrap());
        let eng = SemVer::parse("0.1.0").unwrap();

        let patch = select_upgrade_candidate(
            cur.clone(),
            &cands,
            eng.clone(),
            crate::RPACK_FORMAT,
            UpgradeLevel::Patch,
        );
        assert_eq!(
            patch.selected.unwrap().version,
            SemVer::parse("1.2.4").unwrap()
        );

        let minor = select_upgrade_candidate(
            cur.clone(),
            &cands,
            eng.clone(),
            crate::RPACK_FORMAT,
            UpgradeLevel::Minor,
        );
        assert_eq!(
            minor.selected.unwrap().version,
            SemVer::parse("1.3.0").unwrap()
        );

        let major =
            select_upgrade_candidate(cur, &cands, eng, crate::RPACK_FORMAT, UpgradeLevel::Major);
        assert_eq!(
            major.selected.unwrap().version,
            SemVer::parse("2.0.0").unwrap()
        );
        assert_eq!(
            major.newer_requires_engine,
            Some((
                SemVer::parse("3.0.0").unwrap(),
                SemVer::parse("0.5.0").unwrap()
            ))
        );
    }

    #[test]
    fn forge_agnostic_owner_namespaces_across_github_gitlab_codeberg_forgejo_artifactory() {
        let official = OciPackRef::parse(
            "1.3.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert!(official.is_official_default());
        assert_eq!(official.expected_namespace(None), None);

        let gh = OciPackRef::parse("ghcr.io/trailofbits/fouine-crypto:0.3.0").unwrap();
        assert_eq!(gh.expected_namespace(None).as_deref(), Some("trailofbits"));

        let gl = OciPackRef::parse("registry.gitlab.com/sec-ops/k8s/rules:1.0.0").unwrap();
        assert_eq!(gl.expected_namespace(None).as_deref(), Some("sec-ops"));

        let cb = OciPackRef::parse("codeberg.org/eurosec/gdpr-sast:0.2.0").unwrap();
        assert_eq!(cb.expected_namespace(None).as_deref(), Some("eurosec"));

        let art = OciPackRef::parse("artifactory.corp.internal/sec-oci/acme-rules:0.4.1").unwrap();
        assert_eq!(
            art.expected_namespace(Some("acme")).as_deref(),
            Some("acme")
        );
    }

    #[test]
    fn adr016_official_rule_validators_enforce_id_domain_name_and_allow_cross_domain_terms() {
        let ok_pack = CompiledRulePack::compile_yaml_documents(&[
            (
                "ok.yaml",
                r#"
apiVersion: fouine.hibou.dev/v1
kind: RuleSet
rules:
  - kind: SearchRule
    id: H-JAVA-001
    name: regex-dos
    languages: [java]
    cwe: [CWE-1333]
    severity: WARNING
    message: ReDoS risk.
    pattern: Pattern.compile($P)
  - kind: SearchRule
    id: H-JAVA-002
    name: static-iv
    languages: [java]
    cwe: [CWE-329]
    severity: WARNING
    message: Static IV risk.
    pattern: new IvParameterSpec($IV)
"#,
            ),
            (
                "ci.yaml",
                r#"
apiVersion: fouine.hibou.dev/v1
kind: RuleSet
rules:
  - kind: GraphRule
    id: H-GHA-001
    name: pull-request-target-checkout
    languages: [kubernetes]
    cwe: [CWE-829]
    severity: ERROR
    message: Untrusted checkout.
    match:
      kinds: [GitHubWorkflowJob]
      where:
        - attr: untrusted_trigger
          op: eq
          value: "true"
  - kind: GraphRule
    id: H-GLCI-001
    name: mutable-latest-image
    languages: [kubernetes]
    cwe: [CWE-829]
    severity: WARNING
    message: Mutable image.
    match:
      kinds: [GitLabCiJob]
      where:
        - attr: uses_mutable_latest_image
          op: eq
          value: "true"
"#,
            ),
            (
                "sec.yaml",
                r#"
apiVersion: fouine.hibou.dev/v1
kind: SecretRulePack
rules:
  - id: H-SEC-001
    name: docker-swarm-join-token
    message: Docker Swarm join token exposed.
    pattern: "SWMTKN-1-[a-z0-9]+"
    keywords: ["SWMTKN-1-"]
  - id: H-SEC-002
    name: meta-model-api-key
    message: Meta AI model API key exposed.
    pattern: "LLM\\|[0-9]{15}\\|[A-Za-z0-9_-]+"
    keywords: ["LLM|"]
"#,
            ),
        ])
        .unwrap();
        assert!(validate_pack_namespaces(&ok_pack, None).is_ok());

        for (bad_yaml, expected_code) in [
            (
                "rules:\n  - id: H-JAVA-000\n    name: sql-injection\n    languages: [java]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n",
                DiagnosticCode::RuleInvalidId,
            ),
            (
                "rules:\n  - id: H-JAVA-001\n    name: sql-injection\n    languages: [go]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n",
                DiagnosticCode::RuleDomainMismatch,
            ),
            (
                "rules:\n  - id: H-JAVA-001\n    name: java-sql-injection\n    languages: [java]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n",
                DiagnosticCode::RuleInvalidName,
            ),
            (
                "rules:\n  - id: H-JAVA-001\n    name: xxe-typestate\n    languages: [java]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-611 }\n",
                DiagnosticCode::RuleInvalidName,
            ),
            (
                "rules:\n  - id: H-JAVA-001\n    name: cwe89-sqli\n    languages: [java]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n",
                DiagnosticCode::RuleInvalidName,
            ),
            (
                "apiVersion: fouine.hibou.dev/v1\nkind: SecretRulePack\nrules:\n  - id: H-SEC-001\n    name: empty-msg-token\n    pattern: \"tok_[a-z0-9]{12}\"\n",
                DiagnosticCode::RuleInvalidName,
            ),
            (
                "apiVersion: fouine.hibou.dev/v1\nkind: RuleSet\nrules:\n  - kind: GraphRule\n    id: H-GHA-001\n    name: gha-unpinned-action\n    languages: [kubernetes]\n    cwe: [CWE-829]\n    severity: WARNING\n    message: m\n    match:\n      kinds: [GitHubWorkflowJob]\n      where:\n        - attr: has_unpinned_action\n          op: eq\n          value: \"true\"\n",
                DiagnosticCode::RuleInvalidName,
            ),
            (
                "apiVersion: fouine.hibou.dev/v1\nkind: RuleSet\nrules:\n  - kind: GraphRule\n    id: H-GLCI-001\n    name: gitlab-mutable-image\n    languages: [kubernetes]\n    cwe: [CWE-829]\n    severity: WARNING\n    message: m\n    match:\n      kinds: [GitLabCiJob]\n      where:\n        - attr: uses_mutable_latest_image\n          op: eq\n          value: \"true\"\n",
                DiagnosticCode::RuleInvalidName,
            ),
        ] {
            let p = CompiledRulePack::compile_yaml_documents(&[("bad.yaml", bad_yaml)]).unwrap();
            let err = validate_pack_namespaces(&p, None).unwrap_err();
            assert_eq!(err.code, expected_code, "unexpected error: {:?}", err);
        }

        let retired = parse_retired_rules_yaml(
            "RETIRED.yaml",
            "apiVersion: fouine.hibou.dev/v1\nkind: RetiredRules\nretired:\n  - id: H-JAVA-001\n    retired_in: rules/v2.0.0\n",
        )
        .unwrap();
        let reuse_pack = CompiledRulePack::compile_yaml_documents(&[(
            "reuse.yaml",
            "rules:\n  - id: H-JAVA-001\n    name: sql-injection\n    languages: [java]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n",
        )])
        .unwrap();
        assert_eq!(
            validate_pack_namespaces_with_retired(&reuse_pack, None, Some(&retired))
                .unwrap_err()
                .code,
            DiagnosticCode::RuleRetiredId
        );

        let dup_name = CompiledRulePack::compile_yaml_documents(&[(
            "dup.yaml",
            "rules:\n  - id: H-GO-001\n    name: sql-injection\n    languages: [go]\n    message: m\n    pattern: foo()\n    metadata: { cwe: CWE-89 }\n  - id: H-GO-002\n    name: sql-injection\n    languages: [go]\n    message: m\n    pattern: bar()\n    metadata: { cwe: CWE-89 }\n",
        )])
        .unwrap();
        assert_eq!(
            validate_pack_namespaces(&dup_name, None).unwrap_err().code,
            DiagnosticCode::RuleDuplicateName
        );
    }
}
