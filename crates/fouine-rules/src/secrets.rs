#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use fouine_core::{
    ContentDigest, DetSet, DiagnosticCode, RepoPath, RuleId, SpanRegion, SuppressionPolicy,
    contains_suppression_hint, extract_suppressions,
};
use fouine_taint::{Finding, FindingSeverity, InSourceSuppression};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::RuleCompileError;

const MAX_SECRET_SCAN_BYTES: usize = 2 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8192;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledSecretRule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub min_entropy_milli: u32,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub min_digits: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub min_uppercase: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub min_lowercase: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_if_contains: Vec<String>,
    #[serde(default = "default_high_severity")]
    pub severity: FindingSeverity,
    #[serde(default = "default_confidence")]
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    #[serde(default = "default_cwe_id")]
    pub cwe_id: u32,
}

fn default_high_severity() -> FindingSeverity {
    FindingSeverity::Error
}

fn default_confidence() -> String {
    "high".into()
}

fn default_cwe_id() -> u32 {
    798
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub rule_id: String,
    pub rule_name: String,
    pub rel_path: String,
    pub line_1based: u32,
    pub start_col_1based: u32,
    pub end_col_1based: u32,
    pub severity: FindingSeverity,
    pub confidence: String,
    pub cwe_id: u32,
    pub fingerprint: String,
    /// Never contains the raw secret value.
    pub message: String,
    pub suppression: Option<InSourceSuppression>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecretScanOutput {
    pub findings: Vec<SecretFinding>,
    pub invalid_suppression_lines: Vec<(u32, String)>,
}

impl SecretFinding {
    pub fn into_taint_finding(self) -> Finding {
        let path = RepoPath::new(self.rel_path)
            .unwrap_or_else(|_| RepoPath::new("<unknown>").expect("valid"));
        let mut out = Finding {
            concern: fouine_taint::Concern::Security,
            rule_id: RuleId::new(self.rule_id),
            rule_name: self.rule_name,
            cwe_ids: vec![self.cwe_id],
            severity: self.severity,
            message: self.message,
            path: path.clone(),
            region: SpanRegion {
                start_line: self.line_1based.max(1),
                start_column: self.start_col_1based.max(1),
                end_line: self.line_1based.max(1),
                end_column: self.end_col_1based.max(self.start_col_1based.max(1)),
            },
            match_based_id: self.fingerprint,
            flow_hash: None,
            code_flow: Vec::new(),
            suppression: self.suppression,
            dependencies: Some(fouine_ir::FindingDependencies {
                scope: fouine_ir::FindingDependencyKind::File,
                scope_path: None,
                files: vec![path],
            }),
        };
        if out.region.end_column < out.region.start_column {
            out.region.end_column = out.region.start_column;
        }
        out
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped_unsupported_regex: usize,
    pub failed_validation: usize,
}

#[derive(Clone)]
struct CompiledRegexEntry {
    rule: CompiledSecretRule,
    regex: OnceLock<Option<Regex>>,
    path_regex: OnceLock<Option<Regex>>,
}

#[derive(Clone)]
pub struct SecretMatcher {
    entries: Vec<CompiledRegexEntry>,
    automaton: Option<AhoCorasick>,
    keyword_to_rule: Vec<usize>,
    always_run: Vec<usize>,
}

impl std::fmt::Debug for SecretMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretMatcher")
            .field("rule_count", &self.entries.len())
            .field("always_run_count", &self.always_run.len())
            .finish()
    }
}

impl SecretMatcher {
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            automaton: None,
            keyword_to_rule: Vec::new(),
            always_run: Vec::new(),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.entries.len()
    }

    pub fn always_run_count(&self) -> usize {
        self.always_run.len()
    }

    pub fn compile(rules: &[CompiledSecretRule]) -> Self {
        let mut entries = Vec::with_capacity(rules.len());
        let mut patterns: Vec<String> = Vec::new();
        let mut keyword_to_rule: Vec<usize> = Vec::new();
        let mut always_run: Vec<usize> = Vec::new();

        for rule in rules {
            let idx = entries.len();
            let kws: Vec<String> = if rule.keywords.is_empty() {
                extract_literal_keywords(&rule.pattern)
            } else {
                rule.keywords
                    .iter()
                    .map(|k| k.trim().to_ascii_lowercase())
                    .filter(|k| k.len() >= 2)
                    .collect()
            };
            if kws.is_empty() {
                always_run.push(idx);
            } else {
                for kw in kws {
                    patterns.push(kw);
                    keyword_to_rule.push(idx);
                }
            }
            entries.push(CompiledRegexEntry {
                rule: rule.clone(),
                regex: OnceLock::new(),
                path_regex: OnceLock::new(),
            });
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
                .ok()
        };

        Self {
            entries,
            automaton,
            keyword_to_rule,
            always_run,
        }
    }

    pub fn scan_text(&self, rel_path: &str, text: &str) -> Vec<SecretFinding> {
        self.scan_text_with_suppressions(rel_path, text, None)
            .findings
    }

    pub fn scan_text_with_suppressions(
        &self,
        rel_path: &str,
        text: &str,
        known_rule_ids: Option<&DetSet<String>>,
    ) -> SecretScanOutput {
        if self.entries.is_empty()
            || text.is_empty()
            || text.len() > MAX_SECRET_SCAN_BYTES
            || text
                .as_bytes()
                .iter()
                .take(BINARY_SNIFF_BYTES)
                .any(|&b| b == 0)
        {
            return SecretScanOutput::default();
        }

        let sup_outcome = if contains_suppression_hint(text) {
            Some(extract_suppressions(
                text,
                known_rule_ids,
                SuppressionPolicy::RequireJustification,
            ))
        } else {
            None
        };

        let mut candidates: DetSet<usize> = self.always_run.iter().copied().collect();
        if let Some(ac) = &self.automaton {
            // Shared and nested keywords must select every matching rule.
            for m in ac.find_overlapping_iter(text.as_bytes()) {
                if let Some(&rule_idx) = self.keyword_to_rule.get(m.pattern().as_usize()) {
                    candidates.insert(rule_idx);
                }
            }
        }
        if candidates.is_empty() {
            return SecretScanOutput {
                findings: Vec::new(),
                invalid_suppression_lines: sup_outcome
                    .map(|o| {
                        o.invalid_notices
                            .into_iter()
                            .map(|n| (n.line, n.message))
                            .collect()
                    })
                    .unwrap_or_default(),
            };
        }

        let lines: Vec<&str> = text.split('\n').collect();
        let line_starts = compute_line_starts(text);
        let mut out = Vec::new();

        for rule_idx in candidates {
            let entry = &self.entries[rule_idx];
            if let Some(ref pp) = entry.rule.path_pattern {
                let Some(path_re) = entry.path_regex.get_or_init(|| Regex::new(pp).ok()) else {
                    continue;
                };
                if !path_re.is_match(rel_path) {
                    continue;
                }
            }
            let Some(regex) = entry
                .regex
                .get_or_init(|| Regex::new(&entry.rule.pattern).ok())
            else {
                continue;
            };
            let group_idx = entry.rule.secret_group.map(|g| g as usize).unwrap_or(1);
            for caps in regex.captures_iter(text) {
                let Some(m) = caps.get(group_idx).or_else(|| caps.get(0)) else {
                    continue;
                };
                let secret_str = m.as_str();
                if !passes_secret_requirements(&entry.rule, secret_str)
                    || !passes_capture_requirements(&entry.rule, &caps, secret_str)
                {
                    continue;
                }

                let line_idx = byte_offset_to_line_idx(&line_starts, m.start());
                let line_start_byte = line_starts.get(line_idx).copied().unwrap_or(0);
                let start_col_1based = u32::try_from(m.start().saturating_sub(line_start_byte) + 1)
                    .unwrap_or(u32::MAX);
                let line_text = lines.get(line_idx).copied().unwrap_or("");
                let end_byte_on_line = m.end().min(line_start_byte + line_text.len());
                let end_col_1based =
                    u32::try_from(end_byte_on_line.saturating_sub(line_start_byte) + 1)
                        .unwrap_or(start_col_1based);

                let line_1based = u32::try_from(line_idx + 1).unwrap_or(u32::MAX);
                let suppression = sup_outcome.as_ref().and_then(|o| {
                    o.records.iter().find_map(|rec| {
                        let matches_rule = rec.rule_ids.iter().any(|id| {
                            id.as_str() == "*" || id.as_str().eq_ignore_ascii_case(&entry.rule.id)
                        });
                        (rec.target_line == line_1based && matches_rule)
                            .then(|| InSourceSuppression::in_source(rec.justification.clone()))
                    })
                });

                let fp = ContentDigest::hash(
                    "fouine.secret.v1",
                    &[
                        entry.rule.id.as_bytes(),
                        rel_path.as_bytes(),
                        secret_str.as_bytes(),
                    ],
                )
                .to_hex();
                let short_fp = format!("kf:{}", &fp[..32]);
                let message = if !entry.rule.message.is_empty() {
                    entry.rule.message.clone()
                } else {
                    format!(
                        "Potential {} detected (CWE-{})",
                        entry.rule.name, entry.rule.cwe_id
                    )
                };

                out.push(SecretFinding {
                    rule_id: entry.rule.id.clone(),
                    rule_name: entry.rule.name.clone(),
                    rel_path: rel_path.to_string(),
                    line_1based,
                    start_col_1based,
                    end_col_1based,
                    severity: entry.rule.severity,
                    confidence: entry.rule.confidence.clone(),
                    cwe_id: entry.rule.cwe_id,
                    fingerprint: short_fp,
                    message,
                    suppression,
                });
            }
        }

        out.sort_by(|a, b| {
            a.line_1based
                .cmp(&b.line_1based)
                .then(a.start_col_1based.cmp(&b.start_col_1based))
                .then(a.rule_id.cmp(&b.rule_id))
        });
        SecretScanOutput {
            findings: out,
            invalid_suppression_lines: sup_outcome
                .map(|o| {
                    o.invalid_notices
                        .into_iter()
                        .map(|n| (n.line, n.message))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

fn passes_secret_requirements(rule: &CompiledSecretRule, secret_str: &str) -> bool {
    let trimmed = secret_str.trim();
    if trimmed.is_empty() || is_placeholder_secret(trimmed) {
        return false;
    }
    let min_entropy = f64::from(rule.min_entropy_milli) / 1000.0;
    if min_entropy > 0.0 && shannon_entropy(trimmed.as_bytes()) < min_entropy {
        return false;
    }
    if rule.min_digits > 0 || rule.min_uppercase > 0 || rule.min_lowercase > 0 {
        let mut digits = 0u16;
        let mut upper = 0u16;
        let mut lower = 0u16;
        for ch in trimmed.chars() {
            if ch.is_ascii_digit() {
                digits = digits.saturating_add(1);
            } else if ch.is_ascii_uppercase() {
                upper = upper.saturating_add(1);
            } else if ch.is_ascii_lowercase() {
                lower = lower.saturating_add(1);
            }
        }
        if digits < rule.min_digits || upper < rule.min_uppercase || lower < rule.min_lowercase {
            return false;
        }
    }
    if !rule.ignore_if_contains.is_empty() {
        let lower = trimmed.to_ascii_lowercase();
        for needle in &rule.ignore_if_contains {
            let needle_lower = needle.to_ascii_lowercase();
            if !needle_lower.is_empty() && lower.contains(&needle_lower) {
                return false;
            }
        }
    }
    true
}

fn passes_capture_requirements(
    rule: &CompiledSecretRule,
    caps: &regex::Captures<'_>,
    secret_str: &str,
) -> bool {
    match rule.id.as_str() {
        "H-SEC-132" => {
            let Some(raw) = caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4)) else {
                return true;
            };
            let cred = strip_outer_quotes(raw.as_str());
            let pass = cred
                .split_once(':')
                .map(|(_, p)| strip_outer_quotes(p))
                .unwrap_or(cred);
            !pass.is_empty() && !is_placeholder_secret(pass)
        }
        "H-SEC-212" => {
            let pass = secret_str.trim();
            if is_placeholder_secret(pass) {
                return false;
            }
            let lower_pass = pass.to_ascii_lowercase();
            if matches!(
                lower_pass.as_str(),
                "password"
                    | "pass"
                    | "passwd"
                    | "pwd"
                    | "secret"
                    | "token"
                    | "tok"
                    | "pw"
                    | "p"
                    | "x"
                    | "changeme"
                    | "example"
                    | "placeholder"
                    | "redacted"
                    | "dummy"
            ) {
                return false;
            }
            let user = caps.name("username").map(|m| m.as_str()).unwrap_or("");
            let host = caps
                .name("host")
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            user.is_empty() || !user.eq_ignore_ascii_case(pass) || !is_local_or_example_host(&host)
        }
        _ => true,
    }
}

fn strip_outer_quotes(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(t)
}

fn is_local_or_example_host(host: &str) -> bool {
    matches!(
        host,
        "localhost"
            | "127.0.0.1"
            | "::1"
            | "[::1]"
            | "host"
            | "example.com"
            | "example.org"
            | "example"
    ) || host.ends_with(".example")
        || host.ends_with(".example.com")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
}

fn is_placeholder_secret(secret: &str) -> bool {
    if matches!(
        secret.to_ascii_lowercase().as_str(),
        "true" | "false" | "null"
    ) {
        return true;
    }
    let bytes = secret.as_bytes();
    if bytes.len() >= 3 && bytes.iter().all(|&b| b == bytes[0]) {
        return true;
    }
    if secret.starts_with("${") && secret.ends_with('}') {
        return true;
    }
    if secret.starts_with("$(") && secret.ends_with(')') {
        return true;
    }
    if secret.starts_with('<') && secret.ends_with('>') {
        return true;
    }
    if secret.len() >= 3
        && secret.starts_with('%')
        && secret.ends_with('%')
        && secret[1..secret.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return true;
    }
    if secret.starts_with('$')
        && secret[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'{' || b == b'}')
    {
        return true;
    }
    if (secret.starts_with("{{") || secret.starts_with("${{")) && secret.ends_with("}}") {
        return true;
    }
    false
}

pub fn compile_fouine_secret_rules(
    file_label: &str,
    doc: &Value,
) -> Result<Vec<CompiledSecretRule>, RuleCompileError> {
    compile_fouine_secret_rules_with_options(file_label, doc, true)
}

pub fn compile_fouine_secret_rules_with_options(
    file_label: &str,
    doc: &Value,
    validate_regex: bool,
) -> Result<Vec<CompiledSecretRule>, RuleCompileError> {
    compile_fouine_secret_rules_namespaced(file_label, doc, None, validate_regex)
}

pub fn compile_fouine_secret_rules_namespaced(
    file_label: &str,
    doc: &Value,
    namespace: Option<&str>,
    validate_regex: bool,
) -> Result<Vec<CompiledSecretRule>, RuleCompileError> {
    let items = doc
        .get("rules")
        .and_then(|v| v.as_array())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.to_string(),
            message: "SecretRulePack must contain `rules: [...]`".into(),
        })?;
    for node in std::iter::once(doc).chain(items) {
        if node
            .get("concern")
            .is_some_and(|value| value.as_str() != Some("security"))
            || node.get("concerns").is_some()
            || node.pointer("/metadata/concern").is_some()
        {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.into(),
                message: "secret rules always have the security concern".into(),
            });
        }
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw_id = item
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.to_string(),
                message: "secret rule missing `id`".into(),
            })?;
        let id = match namespace {
            Some(ns) if !ns.is_empty() && !raw_id.contains('/') => format!("{ns}/{raw_id}"),
            _ => raw_id.to_string(),
        };
        if id.contains(':') {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleInvalidId,
                source: file_label.to_string(),
                message: format!("secret rule ID `{id}` must not contain `:` (ADR-016 §1.1)"),
            });
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .to_string();
        let message = item
            .get("message")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        let pattern = item
            .get("pattern")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.to_string(),
                message: format!("secret rule `{id}` missing `pattern`"),
            })?
            .to_string();
        if validate_regex {
            Regex::new(&pattern).map_err(|e| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.to_string(),
                message: format!("secret rule `{id}` invalid regex: {e}"),
            })?;
        }
        let path_pattern = item
            .get("path_pattern")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        if validate_regex && let Some(ref pp) = path_pattern {
            Regex::new(pp).map_err(|e| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.to_string(),
                message: format!("secret rule `{id}` invalid path_pattern regex: {e}"),
            })?;
        }
        let secret_group = item
            .get("secret_group")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let min_entropy_milli = item
            .get("min_entropy_milli")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .or_else(|| {
                item.get("min_entropy")
                    .and_then(|v| v.as_f64())
                    .map(|e| (e.max(0.0) * 1000.0).round() as u32)
            })
            .unwrap_or(0);
        let min_digits = item.get("min_digits").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        let min_uppercase = item
            .get("min_uppercase")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let min_lowercase = item
            .get("min_lowercase")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let ignore_if_contains = string_list(item.get("ignore_if_contains"));
        let severity = match item
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("error")
            .to_ascii_lowercase()
            .as_str()
        {
            "warning" | "medium" => FindingSeverity::Warning,
            "note" | "low" | "info" => FindingSeverity::Note,
            _ => FindingSeverity::Error,
        };
        let confidence = item
            .get("confidence")
            .and_then(|v| v.as_str())
            .unwrap_or("high")
            .to_string();
        let cwe_id = item
            .get("cwe_id")
            .and_then(|v| v.as_u64())
            .map(|c| c as u32)
            .unwrap_or(798);
        let keywords = string_list(item.get("keywords"));
        let references = string_list(item.get("references"));

        out.push(CompiledSecretRule {
            id,
            name,
            message,
            pattern,
            secret_group,
            path_pattern,
            min_entropy_milli,
            min_digits,
            min_uppercase,
            min_lowercase,
            ignore_if_contains,
            severity,
            confidence,
            keywords,
            references,
            cwe_id,
        });
    }
    Ok(out)
}

#[derive(Deserialize)]
struct RawKingfisherFile {
    #[serde(default)]
    rules: Vec<RawKingfisherRule>,
}

#[derive(Default, Deserialize)]
struct RawPatternRequirements {
    #[serde(default)]
    min_digits: u16,
    #[serde(default)]
    min_uppercase: u16,
    #[serde(default)]
    min_lowercase: u16,
    #[serde(default)]
    ignore_if_contains: Vec<Value>,
}

#[derive(Deserialize)]
struct RawKingfisherRule {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    betterleaks_secret_group: Option<u32>,
    #[serde(default)]
    min_entropy: Option<f64>,
    #[serde(default)]
    confidence: Option<String>,
    #[serde(default)]
    keywords: Vec<Value>,
    #[serde(default)]
    references: Vec<Value>,
    #[serde(default)]
    examples: Vec<Value>,
    #[serde(default)]
    negative_examples: Vec<Value>,
    #[serde(default)]
    pattern_requirements: Option<RawPatternRequirements>,
}

fn values_to_strings(vals: &[Value]) -> Vec<String> {
    vals.iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect()
}

/// Normalizes upstream secret rule IDs into vendor-free canonical kebab-case slugs (`ADR-016 §1.3, §2.1`).
pub fn normalize_secret_slug(raw_id: &str) -> String {
    let mut s = raw_id.trim();
    for prefix in ["betterleaks.", "kingfisher.", "veles.secrets/", "veles."] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for ch in s.chars() {
        let mapped = match ch {
            'a'..='z' | '0'..='9' => ch,
            'A'..='Z' => ch.to_ascii_lowercase(),
            _ => '-',
        };
        if mapped == '-' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(mapped);
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

/// Parses an existing `H-SEC-*` YAML catalog into a `slug -> H-SEC-NNN` preservation map.
pub fn load_existing_secret_slug_map(yaml: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(val) = serde_saphyr::from_str::<serde_json::Value>(yaml) else {
        return map;
    };
    let Ok(rules) = compile_fouine_secret_rules_with_options("existing", &val, false) else {
        return map;
    };
    for rule in rules {
        map.insert(rule.name, rule.id);
    }
    map
}

/// Imports external Kingfisher rule YAML documents (`rules: [...]`), normalizing IDs to
/// `H-SEC-<NNN>` (`ADR-016 §1.3`) while validating examples and skipping PCRE lookarounds.
pub fn import_kingfisher_yaml(
    sources: &[(&str, &str)],
) -> Result<(Vec<CompiledSecretRule>, ImportReport), RuleCompileError> {
    import_kingfisher_yaml_with_existing(sources, None, 1)
}

/// Same as `import_kingfisher_yaml`, preserving existing `H-SEC-NNN` IDs by canonical `name` slug
/// and starting new allocations at `next_ordinal_floor.max(max_existing + 1)`.
pub fn import_kingfisher_yaml_with_existing(
    sources: &[(&str, &str)],
    existing_ids_by_slug: Option<&BTreeMap<String, String>>,
    start_ordinal_floor: u32,
) -> Result<(Vec<CompiledSecretRule>, ImportReport), RuleCompileError> {
    let mut rules_by_slug: BTreeMap<String, CompiledSecretRule> = BTreeMap::new();
    let mut report = ImportReport::default();

    let mut budget = serde_saphyr::Budget::default();
    budget.max_depth = 512;
    budget.max_events = 2_000_000;
    budget.max_nodes = 1_000_000;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);

    for (label, raw) in sources {
        let doc: RawKingfisherFile = serde_saphyr::from_str_with_options(raw, options.clone())
            .map_err(|e| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: (*label).to_string(),
                message: format!("invalid Kingfisher YAML: {e}"),
            })?;

        for item in doc.rules {
            let Some(raw_id) = item.id else {
                report.failed_validation += 1;
                continue;
            };
            let slug = normalize_secret_slug(&raw_id);
            if slug.len() < 3 {
                report.failed_validation += 1;
                continue;
            }
            let Some(pattern) = item.pattern else {
                report.failed_validation += 1;
                continue;
            };
            let Ok(compiled_re) = Regex::new(&pattern) else {
                report.skipped_unsupported_regex += 1;
                continue;
            };
            let path_pattern = item.path.filter(|p| !p.trim().is_empty());
            if let Some(ref pp) = path_pattern
                && Regex::new(pp).is_err()
            {
                report.skipped_unsupported_regex += 1;
                continue;
            }

            let min_entropy = item.min_entropy.unwrap_or(0.0).max(0.0);
            let reqs = item.pattern_requirements.unwrap_or_default();
            let ignore_if_contains = values_to_strings(&reqs.ignore_if_contains);
            let message = item
                .name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Potential {slug} detected (CWE-798)."));
            let confidence = item.confidence.unwrap_or_else(|| "medium".to_string());
            let severity = match confidence.to_ascii_lowercase().as_str() {
                "low" => FindingSeverity::Warning,
                _ => FindingSeverity::Error,
            };
            let keywords = {
                let explicit = values_to_strings(&item.keywords);
                if explicit.is_empty() {
                    extract_literal_keywords(&pattern)
                } else {
                    explicit
                }
            };
            let references = values_to_strings(&item.references);

            let candidate = CompiledSecretRule {
                id: String::new(),
                name: slug.clone(),
                message,
                pattern: pattern.clone(),
                secret_group: item.betterleaks_secret_group,
                path_pattern,
                min_entropy_milli: (min_entropy * 1000.0).round() as u32,
                min_digits: reqs.min_digits,
                min_uppercase: reqs.min_uppercase,
                min_lowercase: reqs.min_lowercase,
                ignore_if_contains,
                severity,
                confidence,
                keywords,
                references,
                cwe_id: 798,
            };

            let group_idx = candidate.secret_group.map(|g| g as usize).unwrap_or(1);
            let examples = values_to_strings(&item.examples);
            let negative_examples = values_to_strings(&item.negative_examples);
            let mut valid = true;
            for ex in &examples {
                let matched = compiled_re
                    .captures(ex)
                    .and_then(|c| c.get(group_idx).or_else(|| c.get(0)));
                let Some(m) = matched else {
                    valid = false;
                    break;
                };
                if !passes_secret_requirements(&candidate, m.as_str()) {
                    valid = false;
                    break;
                }
            }
            if valid {
                for neg in &negative_examples {
                    if let Some(m) = compiled_re
                        .captures(neg)
                        .and_then(|c| c.get(group_idx).or_else(|| c.get(0)))
                        && passes_secret_requirements(&candidate, m.as_str())
                    {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                report.failed_validation += 1;
                continue;
            }

            if rules_by_slug.insert(slug, candidate).is_none() {
                report.imported += 1;
            }
        }
    }

    let mut next_ord = start_ordinal_floor.max(1);
    if let Some(existing) = existing_ids_by_slug {
        for id in existing.values() {
            if let Some((_, ord_s)) = RuleId::parse_hibou_official(id)
                && let Ok(ord) = ord_s.parse::<u32>()
            {
                next_ord = next_ord.max(ord + 1);
            }
        }
    }

    let mut out = Vec::with_capacity(rules_by_slug.len());
    for (slug, mut rule) in rules_by_slug {
        if let Some(existing_id) = existing_ids_by_slug.and_then(|m| m.get(&slug)) {
            rule.id = existing_id.clone();
        } else {
            rule.id = format!("H-SEC-{next_ord:03}");
            next_ord += 1;
        }
        out.push(rule);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));

    Ok((out, report))
}

fn string_list(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn byte_offset_to_line_idx(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx,
        Err(idx) => idx.saturating_sub(1),
    }
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Extracts a required literal ASCII substring >= 3 chars suitable for Aho-Corasick prefiltering.
fn extract_literal_keywords(pattern: &str) -> Vec<String> {
    let bytes = pattern.as_bytes();

    #[derive(Clone)]
    struct GroupFrame {
        best_before: String,
        poisoned: bool,
    }

    fn flush(best: &mut String, cur: &mut String, poisoned: bool) {
        if !poisoned && cur.len() > best.len() {
            *best = cur.clone();
        }
        cur.clear();
    }

    let mut best = String::new();
    let mut cur = String::new();
    let mut j = 0;
    let mut in_class = false;
    let mut in_comment = false;
    let extended = pattern.starts_with("(?x")
        || pattern.starts_with("(?ix")
        || pattern.starts_with("(?mx")
        || pattern.starts_with("(?imx");
    let mut stack: Vec<GroupFrame> = Vec::new();
    let mut top_poisoned = false;

    while j < bytes.len() {
        let b = bytes[j];
        let poisoned = top_poisoned || stack.last().is_some_and(|f| f.poisoned);
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            j += 1;
            continue;
        }
        if b == b'\\' {
            flush(&mut best, &mut cur, poisoned);
            j += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            j += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            flush(&mut best, &mut cur, poisoned);
            j += 1;
            continue;
        }
        if extended && b == b'#' {
            in_comment = true;
            flush(&mut best, &mut cur, poisoned);
            j += 1;
            continue;
        }
        if extended && b.is_ascii_whitespace() {
            flush(&mut best, &mut cur, poisoned);
            j += 1;
            continue;
        }
        if b == b'(' {
            flush(&mut best, &mut cur, poisoned);
            if bytes.get(j + 1) == Some(&b'?') {
                if bytes.get(j + 2) == Some(&b':') {
                    stack.push(GroupFrame {
                        best_before: best.clone(),
                        poisoned,
                    });
                    j += 3;
                    continue;
                }
                if bytes.get(j + 2) == Some(&b'P')
                    && bytes.get(j + 3) == Some(&b'<')
                    && let Some(gt) = bytes[j + 4..].iter().position(|&c| c == b'>')
                {
                    stack.push(GroupFrame {
                        best_before: best.clone(),
                        poisoned,
                    });
                    j += 5 + gt;
                    continue;
                }
                if let Some(close) = bytes[j + 2..].iter().position(|&c| c == b')')
                    && bytes[j + 2..j + 2 + close]
                        .iter()
                        .all(|c| c.is_ascii_alphabetic() || *c == b'-')
                {
                    j += close + 3;
                    continue;
                }
            }
            stack.push(GroupFrame {
                best_before: best.clone(),
                poisoned,
            });
            j += 1;
            continue;
        }
        if b == b')' {
            flush(&mut best, &mut cur, poisoned);
            if let Some(frame) = stack.pop()
                && (frame.poisoned
                    || bytes.get(j + 1) == Some(&b'?')
                    || bytes.get(j + 1) == Some(&b'*'))
            {
                best = frame.best_before;
            }
            j += 1;
            continue;
        }
        if b == b'|' {
            cur.clear();
            if let Some(top) = stack.last_mut() {
                top.poisoned = true;
                best = top.best_before.clone();
            } else {
                top_poisoned = true;
                best.clear();
            }
            j += 1;
            continue;
        }
        if matches!(b, b'.' | b'*' | b'+' | b'?' | b'{' | b'}' | b'^' | b'$') {
            if matches!(b, b'*' | b'?') && !cur.is_empty() {
                cur.pop();
            }
            flush(&mut best, &mut cur, poisoned);
            j += 1;
            continue;
        }
        if !poisoned && b.is_ascii_graphic() {
            cur.push(b as char);
        } else {
            flush(&mut best, &mut cur, poisoned);
        }
        j += 1;
    }
    let poisoned = top_poisoned || stack.last().is_some_and(|f| f.poisoned);
    flush(&mut best, &mut cur, poisoned);
    if best.len() >= 3 {
        vec![best.to_ascii_lowercase()]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_matcher_detects_redacts_and_suppresses() {
        let rules = vec![CompiledSecretRule {
            id: "H-SEC-999".into(),
            name: "example-api-token".into(),
            message: "Example API Token detected.".into(),
            pattern: r"\b(tok_live_[A-Za-z0-9]{16,32})\b".into(),
            secret_group: None,
            path_pattern: None,
            min_entropy_milli: 3000,
            min_digits: 0,
            min_uppercase: 0,
            min_lowercase: 0,
            ignore_if_contains: vec![],
            severity: FindingSeverity::Error,
            confidence: "high".into(),
            keywords: vec!["tok_live_".into()],
            references: vec![],
            cwe_id: 798,
        }];
        let matcher = SecretMatcher::compile(&rules);

        let fake_high_entropy = "tok_live_9Kx2mQp8Zt4Lv1WnR6Yb";
        let fake_low_entropy = "tok_live_aaaaaaaaaaaaaaaaaaaa";
        let src = format!(
            "const A = \"{fake_high_entropy}\";\n\
             const B = \"{fake_low_entropy}\";\n\
             const C = \"{fake_high_entropy}\"; // kingfisher:ignore -- fixture\n\
             const D = \"{fake_high_entropy}\"; // #nosec H-SEC-999 -- valid test vector\n"
        );
        let hits = matcher.scan_text("src/config.ts", &src);
        assert_eq!(hits.len(), 3, "low entropy skipped, lines 1, 3, 4 captured");
        assert_eq!(hits[0].line_1based, 1);
        assert!(hits[0].suppression.is_none());
        assert_eq!(hits[0].message, "Example API Token detected.");
        assert!(!hits[0].message.contains("9Kx2mQp8"));
        assert!(hits[0].fingerprint.starts_with("kf:"));
        assert_eq!(hits[1].line_1based, 3);
        assert!(hits[1].suppression.is_some());
        assert_eq!(hits[2].line_1based, 4);
        assert_eq!(
            hits[2]
                .suppression
                .as_ref()
                .map(|s| s.justification.as_str()),
            Some("valid test vector")
        );
    }

    #[test]
    fn import_kingfisher_skips_unsupported_pcre_and_validates_examples() {
        let yaml = r#"
rules:
  - id: kingfisher.good.1
    name: Sample Key
    pattern: '(?i)(sample_[a-z0-9]{12})'
    min_entropy: 2.0
    confidence: high
    pattern_requirements:
      min_digits: 2
      ignore_if_contains:
        - example
    examples:
      - 'key = "sample_9kx2mqp8zt4l"'
    negative_examples:
      - 'key = "other_value"'
      - 'key = "sample_example12345"'
      - 'key = "sample_abcdefghijkl"'
  - id: betterleaks.group2.1
    name: Group Two Key
    pattern: 'token=(grp2_[A-Za-z0-9]{12})'
    betterleaks_secret_group: 1
    path: '(?i)\.env$'
    keywords: ['grp2_']
    examples:
      - 'token=grp2_9Kx2mQp8Zt4L'
  - id: kingfisher.pcre.1
    name: Lookaround Rule
    pattern: '(?<=key=)abc[0-9]+'
  - id: kingfisher.bad.1
    name: Bad Example Rule
    pattern: 'exact_[0-9]{6}'
    examples:
      - 'does_not_match'
"#;
        let (rules, report) = import_kingfisher_yaml(&[("test.yml", yaml)]).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped_unsupported_regex, 1);
        assert_eq!(report.failed_validation, 1);
        assert_eq!(rules[0].id, "H-SEC-001");
        assert_eq!(rules[0].name, "good-1");
        assert_eq!(rules[0].message, "Sample Key");
        assert_eq!(rules[1].id, "H-SEC-002");
        assert_eq!(rules[1].name, "group2-1");
        assert_eq!(rules[1].message, "Group Two Key");

        let matcher = SecretMatcher::compile(&rules);
        // `path_pattern` skips non-`.env` paths for `H-SEC-002` (`group2-1`)
        assert!(
            matcher
                .scan_text("src/main.rs", "token=grp2_9Kx2mQp8Zt4L")
                .is_empty()
        );
        assert_eq!(
            matcher
                .scan_text("deploy/.env", "token=grp2_9Kx2mQp8Zt4L")
                .len(),
            1
        );
        // `ignore_if_contains` + placeholder filters reject examples
        assert!(
            matcher
                .scan_text("a.txt", "key = \"sample_example12345\"")
                .is_empty()
        );
    }

    #[test]
    fn secret_rule_metadata_is_not_a_credential() {
        let pack = crate::CompiledRulePack::embedded_default();
        let matcher = pack.ensure_secret_matcher();
        for config in [
            "cloudinaryCloudName: cloud123",
            "cloudinary: { cloud_name: cloud123 }",
            "cloudinary.config({cloud_name: 'cloud123'})",
        ] {
            assert!(
                matcher
                    .scan_text("config.yaml", config)
                    .iter()
                    .any(|hit| hit.rule_id == "H-SEC-104")
            );
        }
        for (id, metadata, actual) in [
            (
                "H-SEC-047",
                "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t",
                "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29tYWJjZA==",
            ),
            (
                "H-SEC-104",
                "Cloudinary cloud name, used as a component",
                "CLOUDINARY_CLOUD_NAME=cloud123",
            ),
            (
                "H-SEC-515",
                "Tableau personal access-token name, used as a component",
                "TABLEAU_PAT_NAME=tokenabc",
            ),
        ] {
            let detects = |text| {
                matcher
                    .scan_text("config.env", text)
                    .iter()
                    .any(|hit| hit.rule_id == id)
            };
            assert!(!detects(metadata), "{id} matched prose or a bare prefix");
            assert!(detects(actual), "{id} missed an assigned value");
        }
    }

    #[test]
    fn azure_account_name_requires_a_value_not_a_prose_mention() {
        let pack = crate::CompiledRulePack::embedded_default();
        let matcher = pack.ensure_secret_matcher();
        let detects = |text| {
            matcher
                .scan_text("config.yaml", text)
                .iter()
                .any(|hit| hit.rule_id == "H-SEC-056")
        };
        assert!(!detects(
            "Detected an Azure Storage account name, used as a component"
        ));
        assert!(!detects(
            "name: \"azure-storage-account-name\"\nmessage: description"
        ));
        assert!(detects("AZURE_STORAGE_ACCOUNT_NAME=storageacct42"));
        assert!(detects(r#""storageAccountName": "storageacct42""#));
        assert!(detects("https://storageacct42.blob.core.windows.net"));
    }

    #[test]
    fn secret_rules_skip_example_and_placeholder_credentials() {
        let pack = crate::CompiledRulePack::embedded_default();
        let matcher = pack.ensure_secret_matcher();
        let detects = |id, file, text| {
            matcher
                .scan_text(file, text)
                .iter()
                .any(|hit| hit.rule_id == id)
        };

        // H-SEC-045: AWS documented example key vs real-shaped key.
        assert!(!detects(
            "H-SEC-045",
            "config.yaml",
            "AWS_KEY=AKIAIOSFODNN7EXAMPLE"
        ));
        assert!(detects(
            "H-SEC-045",
            "config.yaml",
            "AWS_KEY=AKIAQWE2RTYU3IOP4ASD"
        ));

        // H-SEC-132: env var placeholders vs hardcoded basic-auth password.
        assert!(!detects(
            "H-SEC-132",
            "setup.sh",
            r#"curl -sf "$URL" -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS""#
        ));
        assert!(!detects(
            "H-SEC-132",
            "setup.sh",
            r#"curl -sf "$URL" -u "${USER}:${TOKEN}""#
        ));
        assert!(detects(
            "H-SEC-132",
            "setup.sh",
            r#"curl -sf "$URL" -u "admin:s3cr3tP@ssw0rd""#
        ));

        // H-SEC-212: placeholders & user:user on loopback/example vs real passwords or remote hosts.
        for benign in [
            "postgres://hibou:hibou@localhost:5432/hibou?sslmode=disable",
            "postgres://user:pass@host:5432/db?sslmode=require",
            "https://user:token@registry.npmjs.org/axios",
            "https://u:p@hibou.example/?x=1",
            "https://user:secret@mirror.internal/repo",
            "postgres://app:$(DB_PASS)@db.prod.acme.io:5432/app",
            "postgres://app:<password>@db.prod.acme.io:5432/app",
            "postgres://app:%DB_PASS%@db.prod.acme.io:5432/app",
        ] {
            assert!(!detects("H-SEC-212", "cfg.yaml", benign), "FP on {benign}");
        }
        for real in [
            "postgres://hibou:s3cr3tPass99!@localhost:5432/db",
            "postgres://hibou:hibou@db.prod.acme.io:5432/db",
        ] {
            assert!(detects("H-SEC-212", "cfg.yaml", real), "FN on {real}");
        }
    }

    #[test]
    fn embedded_secret_rules_all_compile_valid_regexes() {
        let pack = crate::CompiledRulePack::embedded_default();
        assert!(
            pack.secret_rules.len() >= 600,
            "expected >= 600 embedded secret rules, got {}",
            pack.secret_rules.len()
        );
        for rule in &pack.secret_rules {
            assert!(
                Regex::new(&rule.pattern).is_ok(),
                "invalid secret regex for {}",
                rule.id
            );
            if let Some(ref pp) = rule.path_pattern {
                assert!(
                    Regex::new(pp).is_ok(),
                    "invalid secret path regex for {}",
                    rule.id
                );
            }
        }
        let matcher = pack.ensure_secret_matcher();
        assert!(
            matcher.always_run_count() < 25,
            "too many always_run rules: {}",
            matcher.always_run_count()
        );
        let hibou_hits = matcher.scan_text(
            "config.env",
            "HIBOU_TOKEN=hibou_pat_9Kx2mQp8Zt4Lv1WnR6Yb3Dc5Ef7Hj2Mn4Pq6",
        );
        assert_eq!(hibou_hits.len(), 1);
        assert_eq!(hibou_hits[0].rule_id, "H-SEC-001");
        assert_eq!(hibou_hits[0].rule_name, "hibou-pat");
    }

    #[test]
    fn secret_rules_support_namespaces_single_stanza_show_and_pack_diff() {
        let local_secret = r#"apiVersion: fouine.hibou.dev/v1
kind: SecretRulePack
rules:
  - id: custom-pat
    name: custom-pat
    message: Custom token detected.
    pattern: "cust_[0-9a-z]{16}"
    keywords: ["cust_"]
"#;
        let local_pack = crate::CompiledRulePack::compile_yaml_documents_with_options(
            &[("sec.yaml", local_secret)],
            Some("local"),
            true,
        )
        .unwrap();
        assert_eq!(local_pack.secret_rules[0].id, "local/custom-pat");

        let bad_colon = r#"apiVersion: fouine.hibou.dev/v1
kind: SecretRulePack
rules:
  - id: "bad:colon"
    name: bad-colon
    message: Invalid colon ID.
    pattern: "bad_[0-9a-z]{12}"
"#;
        let err = crate::CompiledRulePack::compile_yaml_documents_with_options(
            &[("bad.yaml", bad_colon)],
            Some("local"),
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, DiagnosticCode::RuleInvalidId);

        let embedded = crate::CompiledRulePack::embedded_default();
        let stanza = embedded.rule_definition("H-SEC-002").unwrap();
        assert!(stanza.contains("H-SEC-002"));
        assert!(!stanza.contains("H-SEC-003"), "stanza={stanza}");

        let modified = local_secret.replace("Custom token detected.", "Updated secret message.");
        let v2_pack = crate::CompiledRulePack::compile_yaml_documents_with_options(
            &[("sec.yaml", &modified)],
            Some("local"),
            true,
        )
        .unwrap();
        let diff = crate::diff_packs(&local_pack, &v2_pack);
        assert_eq!(diff.entries.len(), 1);
        assert_eq!(diff.entries[0].id.as_str(), "local/custom-pat");
        assert_eq!(diff.entries[0].kind, crate::RuleChangeKind::MetadataOnly);
    }
}
