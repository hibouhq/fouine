#![forbid(unsafe_code)]

//! Repository configuration (`.fouine.yaml` / `.fouine/config.yaml`), SemVer upgrade selection,
//! forge-agnostic OCI pack references, glob path matching, and auditable `ignore:` handling
//! (`ADR-014 §4.1–§4.6`, `ADR-010 §2.4`).

use std::fmt;

use serde::{Deserialize, Serialize};

use fouine_core::DiagnosticCode;
use fouine_taint::{Finding, FindingSeverity, InSourceSuppression};

use crate::{CompiledRulePack, RuleCompileError};

pub const DEFAULT_OCI_REGISTRY: &str = "ghcr.io";
pub const DEFAULT_OCI_REPO: &str = "hibouhq/fouine-rules";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_start_matches('v');
        // Strip optional pre-release/build suffix for base precedence comparison.
        let core = s.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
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
        let within_level = match (current, level) {
            (None, _) | (_, UpgradeLevel::Major) => true,
            (Some(cur), UpgradeLevel::Minor) => cand.version.major == cur.major,
            (Some(cur), UpgradeLevel::Patch) => {
                cand.version.major == cur.major && cand.version.minor == cur.minor
            }
        };
        if !within_level {
            continue;
        }

        let compatible = cand.format_version <= supported_format_version
            && cand.min_engine_version <= engine_version;
        if compatible {
            if best_compatible
                .as_ref()
                .is_none_or(|b| cand.version > b.version)
            {
                best_compatible = Some(cand.clone());
            }
        } else if best_blocked.as_ref().is_none_or(|(v, _)| cand.version > *v) {
            best_blocked = Some((cand.version, cand.min_engine_version));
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

/// Validates Docker-Hub-style rule ID namespaces (`ADR-014 §4.2`):
/// - `expected_ns == None` (official `hibouhq/fouine-rules`): all rule IDs must be un-slashed.
/// - `expected_ns == Some(ns)` (external GitHub/GitLab/Codeberg/Forgejo/Artifactory pack):
///   every rule ID must start with `<ns>/` (preventing cross-owner namespace spoofing!).
pub fn validate_pack_namespaces(
    pack: &CompiledRulePack,
    expected_ns: Option<&str>,
) -> Result<(), RuleCompileError> {
    for rule in &pack.rules {
        let id = rule.id.as_str();
        match expected_ns {
            None => {
                if id.contains('/') {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleNamespaceMismatch,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "official rulepack rule `{id}` must not contain a namespace slash"
                        ),
                    });
                }
            }
            Some(ns) => {
                let prefix = format!("{ns}/");
                if !id.starts_with(&prefix) {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleNamespaceMismatch,
                        source: pack.bundle_version.clone(),
                        message: format!(
                            "external rule `{id}` violates expected owner namespace `{ns}/` (anti-spoofing check; use `as:` alias for bucketed private registries)"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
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
                ignore.push(IgnoreEntry {
                    id,
                    reason,
                    paths,
                    expires,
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

/// Pure, linear-time glob matcher supporting `**`, `*`, and `?` over forward-slash repo paths.
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let norm_path = path.trim_start_matches("./").replace('\\', "/");
    let norm_pat = pattern.trim_start_matches("./").replace('\\', "/");
    let pat_chars: Vec<char> = norm_pat.chars().collect();
    let txt_chars: Vec<char> = norm_path.chars().collect();
    glob_match_dp(&pat_chars, &txt_chars)
}

fn glob_match_dp(pat: &[char], txt: &[char]) -> bool {
    let m = pat.len();
    let n = txt.len();
    // DP table `dp[j]` = pattern prefix matches `txt[..j]`
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    let mut i = 0;
    while i < m {
        let mut next = vec![false; n + 1];
        if pat[i] == '*' && i + 1 < m && pat[i + 1] == '*' {
            // `**/` matches zero or more path segments (including empty prefix!).
            let skip_slash = i + 2 < m && pat[i + 2] == '/';
            let mut seen = false;
            for j in 0..=n {
                if dp[j] {
                    seen = true;
                }
                if seen {
                    next[j] = true;
                }
            }
            dp = next;
            i += if skip_slash { 3 } else { 2 };
            continue;
        }
        if pat[i] == '*' {
            for j in 0..=n {
                if dp[j] || (j > 0 && next[j - 1] && txt[j - 1] != '/') {
                    next[j] = true;
                }
            }
        } else if pat[i] == '?' {
            for j in 1..=n {
                if dp[j - 1] && txt[j - 1] != '/' {
                    next[j] = true;
                }
            }
        } else {
            let c = pat[i];
            for j in 1..=n {
                if dp[j - 1] && txt[j - 1] == c {
                    next[j] = true;
                }
            }
        }
        dp = next;
        i += 1;
    }
    dp[n]
}

/// Applies `.fouine.yaml` `ignore:` entries to findings, emitting SARIF `"kind": "external"`
/// suppressions with mandatory justification (`ADR-010 §2.4`, `ADR-014 §4.2`).
pub fn apply_repo_ignores(
    findings: &mut [Finding],
    ignores: &[IgnoreEntry],
    reference_date: Option<&str>,
) {
    if ignores.is_empty() {
        return;
    }
    for finding in findings.iter_mut() {
        if finding.suppression.is_some() {
            continue;
        }
        for ig in ignores {
            if ig.id != finding.rule_id.as_str() {
                continue;
            }
            if let (Some(exp), Some(today)) = (ig.expires.as_deref(), reference_date)
                && exp < today
            {
                continue;
            }
            let path_ok = ig.paths.is_empty()
                || ig
                    .paths
                    .iter()
                    .any(|glob| glob_matches(glob, finding.path.as_str()));
            if path_ok {
                finding.suppression = Some(InSourceSuppression::external(ig.reason.clone()));
                break;
            }
        }
    }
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
  - id: FJ327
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

        let missing_reason = "apiVersion: fouine.hibou.dev/v1\nkind: Config\nignore:\n  - id: FJ327\n    reason: \"   \"\n";
        assert!(RepoConfig::parse_yaml(missing_reason).is_err());
    }

    #[test]
    fn upgrade_selection_respects_major_minor_patch_and_engine_floor() {
        let mk = |v: &str, eng: &str| VersionCandidate {
            version: SemVer::parse(v).unwrap(),
            min_engine_version: SemVer::parse(eng).unwrap(),
            format_version: 1,
            sha256: "a".repeat(64),
        };
        let cands = vec![
            mk("1.2.1", "0.1.0"),
            mk("1.2.4", "0.1.0"),
            mk("1.3.0", "0.1.0"),
            mk("2.0.0", "0.1.0"),
            mk("3.0.0", "0.5.0"),
        ];
        let cur = Some(SemVer::parse("1.2.1").unwrap());
        let eng = SemVer::parse("0.1.0").unwrap();

        let patch = select_upgrade_candidate(cur, &cands, eng, 1, UpgradeLevel::Patch);
        assert_eq!(
            patch.selected.unwrap().version,
            SemVer::parse("1.2.4").unwrap()
        );

        let minor = select_upgrade_candidate(cur, &cands, eng, 1, UpgradeLevel::Minor);
        assert_eq!(
            minor.selected.unwrap().version,
            SemVer::parse("1.3.0").unwrap()
        );

        let major = select_upgrade_candidate(cur, &cands, eng, 1, UpgradeLevel::Major);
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
}
