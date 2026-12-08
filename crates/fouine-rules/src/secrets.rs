#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use fouine_core::{ContentDigest, DetSet, DiagnosticCode, RepoPath, RuleId, SpanRegion};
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
pub struct CompiledSecretRule {
    pub id: String,
    pub name: String,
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

impl SecretFinding {
    pub fn into_taint_finding(self) -> Finding {
        let mut out = Finding {
            rule_id: RuleId::new(self.rule_id),
            rule_name: self.rule_name,
            cwe_ids: vec![self.cwe_id],
            severity: self.severity,
            message: self.message,
            path: RepoPath::new(self.rel_path).unwrap_or_else(|_| RepoPath::new("<unknown>").expect("valid")),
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
        if self.entries.is_empty()
            || text.is_empty()
            || text.len() > MAX_SECRET_SCAN_BYTES
            || text
                .as_bytes()
                .iter()
                .take(BINARY_SNIFF_BYTES)
                .any(|&b| b == 0)
        {
            return Vec::new();
        }

        let mut candidates: DetSet<usize> = self.always_run.iter().copied().collect();
        if let Some(ac) = &self.automaton {
            for m in ac.find_iter(text.as_bytes()) {
                if let Some(&rule_idx) = self.keyword_to_rule.get(m.pattern().as_usize()) {
                    candidates.insert(rule_idx);
                }
            }
        }
        if candidates.is_empty() {
            return Vec::new();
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
            let Some(regex) = entry.regex.get_or_init(|| Regex::new(&entry.rule.pattern).ok())
            else {
                continue;
            };
            let group_idx = entry.rule.secret_group.map(|g| g as usize).unwrap_or(1);
            for caps in regex.captures_iter(text) {
                let Some(m) = caps.get(group_idx).or_else(|| caps.get(0)) else {
                    continue;
                };
                let secret_str = m.as_str();
                if !passes_secret_requirements(&entry.rule, secret_str) {
                    continue;
                }

                let line_idx = byte_offset_to_line_idx(&line_starts, m.start());
                let line_start_byte = line_starts.get(line_idx).copied().unwrap_or(0);
                let start_col_1based =
                    u32::try_from(m.start().saturating_sub(line_start_byte) + 1).unwrap_or(u32::MAX);
                let line_text = lines.get(line_idx).copied().unwrap_or("");
                let end_byte_on_line = m.end().min(line_start_byte + line_text.len());
                let end_col_1based = u32::try_from(
                    end_byte_on_line.saturating_sub(line_start_byte) + 1,
                )
                .unwrap_or(start_col_1based);

                let prev_line = line_idx.checked_sub(1).and_then(|i| lines.get(i).copied());
                let suppression =
                    detect_secret_suppression(&entry.rule.id, line_text, prev_line);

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

                out.push(SecretFinding {
                    rule_id: entry.rule.id.clone(),
                    rule_name: entry.rule.name.clone(),
                    rel_path: rel_path.to_string(),
                    line_1based: u32::try_from(line_idx + 1).unwrap_or(u32::MAX),
                    start_col_1based,
                    end_col_1based,
                    severity: entry.rule.severity,
                    confidence: entry.rule.confidence.clone(),
                    cwe_id: entry.rule.cwe_id,
                    fingerprint: short_fp,
                    message: format!(
                        "Potential {} detected (CWE-{})",
                        entry.rule.name, entry.rule.cwe_id
                    ),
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
        out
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

fn is_placeholder_secret(secret: &str) -> bool {
    if matches!(secret.to_ascii_lowercase().as_str(), "true" | "false" | "null") {
        return true;
    }
    let bytes = secret.as_bytes();
    if bytes.len() >= 3 && bytes.iter().all(|&b| b == bytes[0]) {
        return true;
    }
    if secret.starts_with("${") && secret.ends_with('}') {
        return true;
    }
    if secret.starts_with("$")
        && secret[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'{' || b == b'}')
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
    let items = doc
        .get("rules")
        .and_then(|v| v.as_array())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.to_string(),
            message: "SecretRulePack must contain `rules: [...]`".into(),
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let id = item
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.to_string(),
                message: "secret rule missing `id`".into(),
            })?
            .to_string();
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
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
        if validate_regex
            && let Some(ref pp) = path_pattern
        {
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
        let min_uppercase = item.get("min_uppercase").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        let min_lowercase = item.get("min_lowercase").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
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

/// Imports external Kingfisher rule YAML documents (`rules: [...]`), validating examples and
/// filtering out PCRE lookaround rules unsupported by linear-time `regex`.
pub fn import_kingfisher_yaml(
    sources: &[(&str, &str)],
) -> Result<(Vec<CompiledSecretRule>, ImportReport), RuleCompileError> {
    let mut rules_by_id: BTreeMap<String, CompiledSecretRule> = BTreeMap::new();
    let mut report = ImportReport::default();

    let mut budget = serde_saphyr::Budget::default();
    budget.max_depth = 512;
    budget.max_events = 2_000_000;
    budget.max_nodes = 1_000_000;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);

    for (label, raw) in sources {
        let doc: RawKingfisherFile =
            serde_saphyr::from_str_with_options(raw, options.clone()).map_err(|e| {
                RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: (*label).to_string(),
                    message: format!("invalid Kingfisher YAML: {e}"),
                }
            })?;

        for item in doc.rules {
            let Some(id) = item.id else {
                report.failed_validation += 1;
                continue;
            };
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
            let name = item.name.unwrap_or_else(|| id.clone());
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
                id: id.clone(),
                name,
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

            if rules_by_id.insert(id, candidate).is_none() {
                report.imported += 1;
            }
        }
    }

    Ok((rules_by_id.into_values().collect(), report))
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

fn detect_secret_suppression(
    rule_id: &str,
    line_text: &str,
    prev_line: Option<&str>,
) -> Option<InSourceSuppression> {
    if line_has_suppression(line_text, rule_id) {
        return Some(InSourceSuppression::in_source(extract_justification(line_text)));
    }
    if let Some(prev) = prev_line
        && (prev.to_ascii_lowercase().contains("fouine:ignore")
            || prev.to_ascii_lowercase().contains("kingfisher:ignore"))
        && line_has_suppression(prev, rule_id)
    {
        return Some(InSourceSuppression::in_source(extract_justification(prev)));
    }
    None
}

fn line_has_suppression(line: &str, rule_id: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("kingfisher:ignore") || lower.contains("gitleaks:allow") {
        return true;
    }
    if let Some(pos) = lower.find("fouine:ignore") {
        let rest = &line[pos + "fouine:ignore".len()..];
        let before_reason = rest.split("--").next().unwrap_or("");
        let ids: Vec<&str> = before_reason
            .split(|c: char| c == ',' || c.is_whitespace() || c == ':')
            .filter(|s| !s.is_empty())
            .collect();
        return ids.is_empty() || ids.iter().any(|id| id.eq_ignore_ascii_case(rule_id));
    }
    false
}

fn extract_justification(line: &str) -> String {
    if let Some((_, reason)) = line.split_once("--") {
        let trimmed = reason.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "Inline secret suppression".into()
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
            id: "kingfisher.example.1".into(),
            name: "Example API Token".into(),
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
             const C = \"{fake_high_entropy}\"; // kingfisher:ignore -- fixture\n"
        );
        let hits = matcher.scan_text("src/config.ts", &src);
        assert_eq!(hits.len(), 2, "low entropy skipped, line 1 & 3 captured");
        assert_eq!(hits[0].line_1based, 1);
        assert!(hits[0].suppression.is_none());
        assert!(!hits[0].message.contains("9Kx2mQp8"));
        assert!(hits[0].fingerprint.starts_with("kf:"));
        assert_eq!(hits[1].line_1based, 3);
        assert!(hits[1].suppression.is_some());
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
        assert_eq!(rules[0].id, "betterleaks.group2.1");
        assert_eq!(rules[1].id, "kingfisher.good.1");

        let matcher = SecretMatcher::compile(&rules);
        // `path_pattern` skips non-`.env` paths for `betterleaks.group2.1`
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
        assert_eq!(hibou_hits[0].rule_id, "hibou-pat");
    }
}
