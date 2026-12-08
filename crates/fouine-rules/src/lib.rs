#![forbid(unsafe_code)]

use std::fmt;

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, RuleId, SinkModelId, SourceModelId,
};
use fouine_ir::{LabelBitSet, LanguageId, SanitizerBitSet};
use fouine_taint::{FindingSeverity, TaintRuleSpec};

pub mod cwe;
pub mod matcher;
pub mod prefilter;
pub mod verify;

pub use cwe::{CweValidationError, normalize_cwe_string, validate_cwe_id};
pub use matcher::{CmpOp, CstMatch, PatToken, RuleClause, match_cst_clauses, tokenize_pattern};
pub use prefilter::{LiteralFormula, PatternExpr, PrefilterIndex};
pub use verify::{RuleAnnotation, RuleTestFailure, RuleVerifyReport, parse_annotations};

/// Compiled binary `.rpack` bundle (`ADR-007 §1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompiledRulePack {
    pub format_version: u32,
    pub rules: Vec<CompiledRule>,
    pub taint_specs: Vec<TaintRuleSpec>,
    pub rpack_digest: ContentDigest,
    pub taint_model_pack_digest: ContentDigest,
}

impl CompiledRulePack {
    pub fn compile_yaml_documents(docs: &[(&str, &str)]) -> Result<Self, RuleCompileError> {
        let mut rules = Vec::new();
        let mut taint_specs = Vec::new();

        for (file_label, yaml_src) in docs {
            let value: serde_json::Value =
                serde_saphyr::from_str(yaml_src).map_err(|e| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: (*file_label).to_string(),
                    message: format!("invalid YAML: {e}"),
                })?;

            // Native `fouine/v1` single rule or OpenGrep/Semgrep `rules: [...]` document.
            if value.get("apiVersion").and_then(|v| v.as_str()) == Some("fouine.hibou.dev/v1") {
                let compiled = compile_fouine_v1_rule(file_label, &value)?;
                if let Some(spec) = compiled.to_taint_spec() {
                    taint_specs.push(spec);
                }
                rules.push(compiled);
            } else if let Some(list) = value.get("rules").and_then(|v| v.as_array()) {
                for raw_rule in list {
                    let compiled = compile_opengrep_rule(file_label, raw_rule)?;
                    if let Some(spec) = compiled.to_taint_spec() {
                        taint_specs.push(spec);
                    }
                    rules.push(compiled);
                }
            } else {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: (*file_label).to_string(),
                    message: "expected `apiVersion: fouine.hibou.dev/v1` or `rules: [...]`".into(),
                });
            }
        }

        rules.sort_by(|a, b| a.id.cmp(&b.id));
        taint_specs.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

        let rules_json = serde_json::to_vec(&rules).expect("CompiledRule serializes");
        let taint_json = serde_json::to_vec(&taint_specs).expect("TaintRuleSpec serializes");

        Ok(Self {
            format_version: 1,
            rules,
            taint_specs,
            rpack_digest: ContentDigest::hash("fouine.rpack.v1", &[&rules_json]),
            taint_model_pack_digest: ContentDigest::hash("fouine.taint-models.v1", &[&taint_json]),
        })
    }

    pub fn builtin_default() -> Self {
        let mut rules = builtin_rules();
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        let mut taint_specs: Vec<TaintRuleSpec> = rules
            .iter()
            .filter_map(CompiledRule::to_taint_spec)
            .collect();
        taint_specs.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

        let rules_json = serde_json::to_vec(&rules).expect("CompiledRule serializes");
        let taint_json = serde_json::to_vec(&taint_specs).expect("TaintRuleSpec serializes");

        Self {
            format_version: 1,
            rules,
            taint_specs,
            rpack_digest: ContentDigest::hash("fouine.rpack.v1", &[&rules_json]),
            taint_model_pack_digest: ContentDigest::hash("fouine.taint-models.v1", &[&taint_json]),
        }
    }

    pub fn known_rule_ids(&self) -> DetSet<String> {
        self.rules
            .iter()
            .map(|r| r.id.as_str().to_string())
            .collect()
    }

    pub fn ast_rule_meta(&self) -> DetMap<String, (String, Vec<u32>, FindingSeverity)> {
        self.rules
            .iter()
            .map(|r| {
                (
                    r.id.as_str().to_string(),
                    (r.name.clone(), r.cwe_ids.clone(), r.severity),
                )
            })
            .collect()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    pub fn build_prefilter_for_language(&self, lang: LanguageId) -> PrefilterIndex {
        let entries: Vec<(RuleId, PatternExpr)> = self
            .rules
            .iter()
            .filter(|r| r.languages.contains(&lang))
            .filter_map(|r| r.pattern_expr.clone().map(|expr| (r.id.clone(), expr)))
            .collect();
        PrefilterIndex::compile(&entries)
    }

    /// Evaluates compiled structural CST rules on a parsed `tree-sitter::Tree` using the
    /// monotonic `aho-corasick` prefilter (or full bypass when `disable_prefilter == true` for Gate 4).
    pub fn match_cst_rules(
        &self,
        tree: &tree_sitter::Tree,
        lang: LanguageId,
        source: &str,
        disable_prefilter: bool,
    ) -> Vec<CstMatch> {
        let prefilter = self.build_prefilter_for_language(lang);
        let candidates: DetSet<RuleId> = if disable_prefilter {
            self.rules
                .iter()
                .filter(|r| r.languages.contains(&lang))
                .map(|r| r.id.clone())
                .collect()
        } else {
            prefilter.candidate_rules(source.as_bytes())
        };

        let active: Vec<(RuleId, RuleClause)> = self
            .rules
            .iter()
            .filter(|r| r.languages.contains(&lang) && candidates.contains(&r.id))
            .filter_map(|r| r.rule_clause.clone().map(|c| (r.id.clone(), c)))
            .collect();

        match_cst_clauses(tree, source, &active)
    }

    /// Evaluates user-authored OpenGrep `mode: taint` YAML rules (`pattern-sources`,
    /// `pattern-sanitizers`, `pattern-sinks`) on a parsed CST using dataflow identifier tracing!
    pub fn match_dynamic_taint_rules(
        &self,
        tree: &tree_sitter::Tree,
        lang: LanguageId,
        source: &str,
    ) -> Vec<CstMatch> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if !rule.languages.contains(&lang) {
                continue;
            }
            let Some(ref dt) = rule.dynamic_taint else {
                continue;
            };
            let src_rules: Vec<(RuleId, RuleClause)> = dt
                .sources
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("src_{i}")), c.clone()))
                .collect();
            let san_rules: Vec<(RuleId, RuleClause)> = dt
                .sanitizers
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("san_{i}")), c.clone()))
                .collect();
            let sink_rules: Vec<(RuleId, RuleClause)> = dt
                .sinks
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("sink_{i}")), c.clone()))
                .collect();

            let src_matches = match_cst_clauses(tree, source, &src_rules);
            if src_matches.is_empty() {
                continue;
            }
            let san_matches = match_cst_clauses(tree, source, &san_rules);
            let sink_matches = match_cst_clauses(tree, source, &sink_rules);
            if sink_matches.is_empty() {
                continue;
            }

            // Collect tainted identifiers bound on source lines and cleared on sanitizer lines.
            let mut tainted_vars = DetSet::new();
            for sm in &src_matches {
                if let Some(var) = assigned_lhs_ident(source, sm.span.start_byte as usize) {
                    tainted_vars.insert(var);
                }
            }
            for sm in &san_matches {
                if let Some(var) = assigned_lhs_ident(source, sm.span.start_byte as usize) {
                    tainted_vars.remove(&var);
                }
                for val in sm.bindings.values() {
                    tainted_vars.remove(val.trim());
                }
            }

            for sink in sink_matches {
                let sink_src = source
                    .get(sink.span.start_byte as usize..sink.span.end_byte as usize)
                    .unwrap_or("");
                let direct_source = src_matches.iter().any(|s| {
                    s.span.start_byte >= sink.span.start_byte
                        && s.span.end_byte <= sink.span.end_byte
                });
                let via_tainted_var = tainted_vars.iter().any(|v| sink_src.contains(v.as_str()));
                if direct_source || via_tainted_var {
                    out.push(CstMatch {
                        rule_id: rule.id.clone(),
                        span: sink.span,
                        normalized_match: sink.normalized_match,
                        bindings: sink.bindings,
                    });
                }
            }
        }
        out
    }

    /// Merges extra custom/OpenGrep rules onto this pack (overriding matching rule IDs).
    pub fn merge_rules(&self, extra: &Self) -> Self {
        let mut by_id: DetMap<RuleId, CompiledRule> = self
            .rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        for r in &extra.rules {
            by_id.insert(r.id.clone(), r.clone());
        }
        let rules: Vec<CompiledRule> = by_id.into_values().collect();
        let mut taint_specs: Vec<TaintRuleSpec> = rules
            .iter()
            .filter_map(CompiledRule::to_taint_spec)
            .collect();
        taint_specs.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

        let rules_json = serde_json::to_vec(&rules).expect("CompiledRule serializes");
        let taint_json = serde_json::to_vec(&taint_specs).expect("TaintRuleSpec serializes");

        Self {
            format_version: 1,
            rules,
            taint_specs,
            rpack_digest: ContentDigest::hash("fouine.rpack.v1", &[&rules_json]),
            taint_model_pack_digest: ContentDigest::hash("fouine.taint-models.v1", &[&taint_json]),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicTaintClauses {
    pub sources: Vec<RuleClause>,
    pub propagators: Vec<RuleClause>,
    pub sanitizers: Vec<RuleClause>,
    pub sinks: Vec<RuleClause>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompiledRule {
    pub id: RuleId,
    pub name: String,
    pub languages: Vec<LanguageId>,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub message: String,
    pub mode: RuleMode,
    pub pattern_expr: Option<PatternExpr>,
    pub rule_clause: Option<RuleClause>,
    #[serde(default)]
    pub dynamic_taint: Option<DynamicTaintClauses>,
    pub regex_pattern: Option<String>,
    pub fix: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    Search,
    Taint {
        source_models: Vec<SourceModelId>,
        sink_models: Vec<SinkModelId>,
        required_labels: u64,
        sanitizer_mask: u64,
    },
    Graph,
}

impl CompiledRule {
    pub fn to_taint_spec(&self) -> Option<TaintRuleSpec> {
        match &self.mode {
            RuleMode::Taint {
                source_models,
                sink_models,
                required_labels,
                sanitizer_mask,
            } => Some(TaintRuleSpec {
                rule_id: self.id.clone(),
                rule_name: self.name.clone(),
                languages: self.languages.clone(),
                cwe_ids: self.cwe_ids.clone(),
                severity: self.severity,
                message: self.message.clone(),
                source_models: source_models.iter().copied().collect(),
                sink_models: sink_models.iter().copied().collect(),
                required_labels: LabelBitSet(*required_labels),
                sanitizer_mask: SanitizerBitSet(*sanitizer_mask),
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleCompileError {
    pub code: DiagnosticCode,
    pub source: String,
    pub message: String,
}

impl fmt::Display for RuleCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}",
            self.code.as_str(),
            self.source,
            self.message
        )
    }
}

impl std::error::Error for RuleCompileError {}

fn compile_fouine_v1_rule(
    file_label: &str,
    val: &serde_json::Value,
) -> Result<CompiledRule, RuleCompileError> {
    let id = val
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: "missing rule `id`".into(),
        })?;
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(id)
        .to_string();
    let message = val
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or(&name)
        .to_string();
    let severity = parse_severity(val.get("severity").and_then(|v| v.as_str()));
    let cwe_ids = extract_and_validate_cwes(file_label, id, val.get("cwe"))?;
    let languages = extract_languages(
        val.get("languages"),
        val.get("kind").and_then(|v| v.as_str()),
    );

    let kind = val
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("SearchRule");
    let mode = match kind {
        "TaintRule" => {
            let sources = extract_u32_list(val.get("sources"))
                .into_iter()
                .map(SourceModelId)
                .collect();
            let sinks = extract_u32_list(val.get("sinks"))
                .into_iter()
                .map(SinkModelId)
                .collect();
            let sanitizers: u64 = extract_u32_list(val.get("sanitizers"))
                .into_iter()
                .fold(0u64, |acc, s| acc | (1u64 << (s & 63)));
            RuleMode::Taint {
                source_models: sources,
                sink_models: sinks,
                required_labels: 1,
                sanitizer_mask: sanitizers,
            }
        }
        "GraphRule" => RuleMode::Graph,
        _ => RuleMode::Search,
    };

    let pattern_expr = extract_pattern_expr(val)?;
    let rule_clause = compile_rule_clause(val)?;
    let regex_pattern = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(ref pat) = regex_pattern {
        regex::Regex::new(pat).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("invalid regex in rule {id}: {e}"),
        })?;
    }

    Ok(CompiledRule {
        id: RuleId::new(id),
        name,
        languages,
        cwe_ids,
        severity,
        message,
        mode,
        pattern_expr,
        rule_clause,
        dynamic_taint: None,
        regex_pattern,
        fix: val.get("fix").and_then(|v| v.as_str()).map(String::from),
    })
}

fn compile_clause_list(
    val: Option<&serde_json::Value>,
) -> Result<Vec<RuleClause>, RuleCompileError> {
    let mut out = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(c) = compile_rule_clause(item)? {
                out.push(c);
            }
        }
    }
    Ok(out)
}

fn compile_opengrep_rule(
    file_label: &str,
    val: &serde_json::Value,
) -> Result<CompiledRule, RuleCompileError> {
    // Reject forbidden OpenGrep/Semgrep operations explicitly (`ADR-007 §3`).
    check_forbidden_keys(file_label, val)?;

    let id = val
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: "missing rule `id`".into(),
        })?;
    let message = val
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or(id)
        .to_string();
    let severity = parse_severity(val.get("severity").and_then(|v| v.as_str()));
    let cwe_val = val.get("metadata").and_then(|m| m.get("cwe"));
    let cwe_ids = extract_and_validate_cwes(file_label, id, cwe_val)?;
    let languages = extract_languages(val.get("languages"), None);

    let mode = if val.get("mode").and_then(|v| v.as_str()) == Some("taint") {
        RuleMode::Taint {
            source_models: vec![SourceModelId(1)],
            sink_models: vec![SinkModelId(1)],
            required_labels: 1,
            sanitizer_mask: 1,
        }
    } else {
        RuleMode::Search
    };

    let pattern_expr = extract_pattern_expr(val)?;
    let rule_clause = compile_rule_clause(val)?;
    let regex_pattern = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(ref pat) = regex_pattern {
        regex::Regex::new(pat).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("invalid regex in rule {id}: {e}"),
        })?;
    }

    let dynamic_taint = if val.get("mode").and_then(|v| v.as_str()) == Some("taint") {
        let sources = compile_clause_list(val.get("pattern-sources"))?;
        let propagators = compile_clause_list(val.get("pattern-propagators"))?;
        let sanitizers = compile_clause_list(val.get("pattern-sanitizers"))?;
        let sinks = compile_clause_list(val.get("pattern-sinks"))?;
        if !sources.is_empty() && !sinks.is_empty() {
            Some(DynamicTaintClauses {
                sources,
                propagators,
                sanitizers,
                sinks,
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok(CompiledRule {
        id: RuleId::new(id),
        name: id.to_string(),
        languages,
        cwe_ids,
        severity,
        message,
        mode,
        pattern_expr,
        rule_clause,
        dynamic_taint,
        regex_pattern,
        fix: val.get("fix").and_then(|v| v.as_str()).map(String::from),
    })
}

fn compile_rule_clause(val: &serde_json::Value) -> Result<Option<RuleClause>, RuleCompileError> {
    if let Some(p) = val.get("pattern").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::Pattern(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-inside").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternInside(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-not").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternNot(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-not-inside").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternNotInside(tokenize_pattern(p))));
    }
    if let Some(var) = val.get("focus-metavariable").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::FocusMetavariable(var.trim().to_string())));
    }
    if let Some(mvr) = val.get("metavariable-regex")
        && let (Some(mv), Some(re)) = (
            mvr.get("metavariable").and_then(|v| v.as_str()),
            mvr.get("regex").and_then(|v| v.as_str()),
        )
    {
        regex::Regex::new(re).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "metavariable-regex".into(),
            message: format!("invalid metavariable regex: {e}"),
        })?;
        return Ok(Some(RuleClause::MetavariableRegex {
            metavariable: mv.trim().to_string(),
            regex: re.to_string(),
        }));
    }
    if let Some(mvc) = val.get("metavariable-comparison")
        && let Some(comp) = mvc.get("comparison").and_then(|v| v.as_str())
        && let Some((mv, op, rhs)) = matcher::parse_comparison_expr(comp)
    {
        return Ok(Some(RuleClause::MetavariableComparison {
            metavariable: mv,
            op,
            rhs,
        }));
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        return Ok(Some(RuleClause::Patterns(out)));
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        return Ok(Some(RuleClause::PatternEither(out)));
    }
    Ok(None)
}

fn check_forbidden_keys(file_label: &str, val: &serde_json::Value) -> Result<(), RuleCompileError> {
    if let Some(map) = val.as_object() {
        for (ks, v) in map {
            if ks == "pattern-where-python" {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RulePythonEval,
                    source: file_label.into(),
                    message: "pattern-where-python is refused (RCE hazard; removed in OpenGrep v2)"
                        .into(),
                });
            }
            if ks.starts_with("r2c-internal-") {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: file_label.into(),
                    message: format!("proprietary directive `{ks}` is unsupported"),
                });
            }
            check_forbidden_keys(file_label, v)?;
        }
    } else if let Some(seq) = val.as_array() {
        for item in seq {
            check_forbidden_keys(file_label, item)?;
        }
    }
    Ok(())
}

fn extract_pattern_expr(val: &serde_json::Value) -> Result<Option<PatternExpr>, RuleCompileError> {
    if let Some(pat) = val.get("pattern").and_then(|v| v.as_str()) {
        return Ok(Some(PatternExpr::from_code_snippet(pat)));
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            if let Some(p) = item.get("pattern").and_then(|v| v.as_str()) {
                children.push(PatternExpr::from_code_snippet(p));
            } else if let Some(p) = item.get("pattern-inside").and_then(|v| v.as_str()) {
                children.push(PatternExpr::from_code_snippet(p));
            } else if let Some(p) = item.get("pattern-not").and_then(|v| v.as_str()) {
                children.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
                    p,
                ))));
            } else if let Some(p) = item.get("pattern-not-inside").and_then(|v| v.as_str()) {
                children.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
                    p,
                ))));
            } else if let Some(either) = item.get("pattern-either")
                && let Some(sub) = extract_pattern_expr(item)?
            {
                let _ = either;
                children.push(sub);
            }
        }
        return Ok(Some(PatternExpr::And(children)));
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            if let Some(sub) = extract_pattern_expr(item)? {
                children.push(sub);
            }
        }
        return Ok(Some(PatternExpr::Or(children)));
    }
    Ok(None)
}

fn extract_and_validate_cwes(
    file_label: &str,
    rule_id: &str,
    raw: Option<&serde_json::Value>,
) -> Result<Vec<u32>, RuleCompileError> {
    let Some(val) = raw else {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}` is missing mandatory MITRE CWE mapping"),
        });
    };

    let mut out = Vec::new();
    let mut collect_one = |item: &serde_json::Value| -> Result<(), RuleCompileError> {
        let id = if let Some(n) = item.as_u64() {
            u32::try_from(n).unwrap_or(0)
        } else if let Some(s) = item.as_str() {
            normalize_cwe_string(s).ok_or_else(|| RuleCompileError {
                code: DiagnosticCode::RuleInvalidCwe,
                source: file_label.into(),
                message: format!("rule `{rule_id}` has invalid CWE value `{s}`"),
            })?
        } else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleInvalidCwe,
                source: file_label.into(),
                message: format!("rule `{rule_id}` has non-string/non-integer CWE"),
            });
        };

        validate_cwe_id(id).map_err(|err| RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}`: {err}"),
        })?;
        if !out.contains(&id) {
            out.push(id);
        }
        Ok(())
    };

    if let Some(seq) = val.as_array() {
        for item in seq {
            collect_one(item)?;
        }
    } else {
        collect_one(val)?;
    }

    if out.is_empty() {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}` must declare at least one concrete CWE"),
        });
    }
    out.sort_unstable();
    Ok(out)
}

fn extract_languages(val: Option<&serde_json::Value>, kind: Option<&str>) -> Vec<LanguageId> {
    let mut langs = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(s) = item.as_str() {
                let l = match s.to_ascii_lowercase().as_str() {
                    "java" => LanguageId::Java,
                    "go" | "golang" => LanguageId::Go,
                    "rust" | "rs" => LanguageId::Rust,
                    "ts" | "tsx" | "js" | "jsx" | "typescript" | "javascript" => {
                        LanguageId::TypeScript
                    }
                    "py" | "python" => LanguageId::Python,
                    "helm" => LanguageId::Helm,
                    "k8s" | "kubernetes" | "yaml" => LanguageId::Kubernetes,
                    "tf" | "terraform" | "hcl" => LanguageId::Terraform,
                    "docker" | "dockerfile" => LanguageId::Dockerfile,
                    _ => LanguageId::Unknown,
                };
                if !langs.contains(&l) {
                    langs.push(l);
                }
            }
        }
    }
    if langs.is_empty() && kind == Some("GraphRule") {
        langs.push(LanguageId::Kubernetes);
        langs.push(LanguageId::Helm);
    }
    langs
}

fn extract_u32_list(val: Option<&serde_json::Value>) -> Vec<u32> {
    val.and_then(|v| v.as_array())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_severity(s: Option<&str>) -> FindingSeverity {
    match s.unwrap_or("WARNING").to_ascii_uppercase().as_str() {
        "ERROR" | "HIGH" | "CRITICAL" => FindingSeverity::Error,
        "INFO" | "LOW" | "NOTE" => FindingSeverity::Note,
        _ => FindingSeverity::Warning,
    }
}

/// Shared canonical model IDs used across Tier-1 & Tier-2 code frontends.
pub mod models {
    use fouine_core::{SanitizerModelId, SinkModelId, SourceModelId};

    pub const SRC_HTTP_INPUT: SourceModelId = SourceModelId(1);
    pub const SRC_ENV_OR_CLI: SourceModelId = SourceModelId(2);

    pub const SINK_SQL_EXEC: SinkModelId = SinkModelId(1);
    pub const SINK_CMD_EXEC: SinkModelId = SinkModelId(2);
    pub const SINK_PATH_TRAVERSAL: SinkModelId = SinkModelId(3);
    pub const SINK_XSS_HTML: SinkModelId = SinkModelId(4);
    pub const SINK_SSRF_HTTP: SinkModelId = SinkModelId(5);
    pub const SINK_DESERIALIZATION: SinkModelId = SinkModelId(6);

    pub const SAN_SQL_PARAM: SanitizerModelId = SanitizerModelId(0);
    pub const SAN_CMD_ALLOWLIST: SanitizerModelId = SanitizerModelId(1);
    pub const SAN_PATH_CLEAN: SanitizerModelId = SanitizerModelId(2);
    pub const SAN_HTML_ESCAPE: SanitizerModelId = SanitizerModelId(3);
    pub const SAN_URL_ALLOWLIST: SanitizerModelId = SanitizerModelId(4);
    pub const SAN_INT_PARSE: SanitizerModelId = SanitizerModelId(5);

    pub const SAN_MASK_SQL: u64 = (1 << 0) | (1 << 5);
    pub const SAN_MASK_CMD: u64 = (1 << 1) | (1 << 5);
    pub const SAN_MASK_PATH: u64 = 1 << 2;
    pub const SAN_MASK_XSS: u64 = (1 << 3) | (1 << 5);
    pub const SAN_MASK_SSRF: u64 = 1 << 4;
}

/// Built-in first-party Apache-2.0 rule definitions covering Code SAST (Java/Go/Rust/TS/Python)
/// and IaC (K8s/Helm/Terraform/Dockerfile) with mandatory CWE mappings.
fn builtin_rules() -> Vec<CompiledRule> {
    use models::*;
    vec![
        // Java (`FJ*`)
        taint_rule(
            "FJ089",
            "jdbc-sqli-concat",
            vec![LanguageId::Java],
            vec![89],
            FindingSeverity::Error,
            "Untrusted input flows into SQL query execution without parameterization (CWE-89).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_SQL_EXEC],
            SAN_MASK_SQL,
        ),
        taint_rule(
            "FJ078",
            "java-command-injection",
            vec![LanguageId::Java],
            vec![78],
            FindingSeverity::Error,
            "Untrusted input flows into OS command execution (CWE-78).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_CMD_EXEC],
            SAN_MASK_CMD,
        ),
        taint_rule(
            "FJ022",
            "java-path-traversal",
            vec![LanguageId::Java],
            vec![22],
            FindingSeverity::Error,
            "Untrusted input flows into filesystem path access without canonicalization (CWE-22).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_PATH_TRAVERSAL],
            SAN_MASK_PATH,
        ),
        taint_rule(
            "FJ502",
            "java-unsafe-deserialization",
            vec![LanguageId::Java],
            vec![502],
            FindingSeverity::Error,
            "Untrusted stream flows into ObjectInputStream deserialization (CWE-502).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_DESERIALIZATION],
            0,
        ),
        // Go (`FG*`)
        taint_rule(
            "FG089",
            "go-sql-injection",
            vec![LanguageId::Go],
            vec![89],
            FindingSeverity::Error,
            "Untrusted input flows into database/sql query string (CWE-89).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_SQL_EXEC],
            SAN_MASK_SQL,
        ),
        taint_rule(
            "FG078",
            "go-exec-command-injection",
            vec![LanguageId::Go],
            vec![78],
            FindingSeverity::Error,
            "Untrusted input flows into os/exec Command invocation (CWE-78).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_CMD_EXEC],
            SAN_MASK_CMD,
        ),
        taint_rule(
            "FG022",
            "go-path-traversal",
            vec![LanguageId::Go],
            vec![22],
            FindingSeverity::Error,
            "Untrusted input flows into os.ReadFile/os.Open path without containment (CWE-22).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_PATH_TRAVERSAL],
            SAN_MASK_PATH,
        ),
        // Rust (`FR*`)
        taint_rule(
            "FR089",
            "rust-raw-sql-injection",
            vec![LanguageId::Rust],
            vec![89],
            FindingSeverity::Error,
            "Untrusted input flows into raw SQL query execution (CWE-89).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_SQL_EXEC],
            SAN_MASK_SQL,
        ),
        taint_rule(
            "FR078",
            "rust-command-injection",
            vec![LanguageId::Rust],
            vec![78],
            FindingSeverity::Error,
            "Untrusted input flows into std::process::Command / tokio::process::Command (CWE-78).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_CMD_EXEC],
            SAN_MASK_CMD,
        ),
        // JS/TS (`FT*`)
        taint_rule(
            "FT089",
            "ts-sql-injection",
            vec![LanguageId::TypeScript],
            vec![89],
            FindingSeverity::Error,
            "Untrusted input flows into raw SQL query execution (CWE-89).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_SQL_EXEC],
            SAN_MASK_SQL,
        ),
        taint_rule(
            "FT078",
            "ts-child-process-injection",
            vec![LanguageId::TypeScript],
            vec![78],
            FindingSeverity::Error,
            "Untrusted input flows into child_process exec/execSync (CWE-78).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_CMD_EXEC],
            SAN_MASK_CMD,
        ),
        taint_rule(
            "FT079",
            "ts-xss-inner-html",
            vec![LanguageId::TypeScript],
            vec![79],
            FindingSeverity::Error,
            "Untrusted input flows into HTML/DOM sink without escaping (CWE-79).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_XSS_HTML],
            SAN_MASK_XSS,
        ),
        // Python Tier-2 (`FP*`)
        taint_rule(
            "FP089",
            "python-sql-injection",
            vec![LanguageId::Python],
            vec![89],
            FindingSeverity::Error,
            "Untrusted input flows into cursor.execute SQL query (CWE-89).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_SQL_EXEC],
            SAN_MASK_SQL,
        ),
        taint_rule(
            "FP078",
            "python-os-command-injection",
            vec![LanguageId::Python],
            vec![78],
            FindingSeverity::Error,
            "Untrusted input flows into os.system / subprocess shell execution (CWE-78).",
            vec![SRC_HTTP_INPUT, SRC_ENV_OR_CLI],
            vec![SINK_CMD_EXEC],
            SAN_MASK_CMD,
        ),
        // Kubernetes & Helm (`FK*`)
        graph_rule(
            "FK001",
            "privileged-container",
            vec![LanguageId::Kubernetes, LanguageId::Helm],
            vec![250],
            FindingSeverity::Error,
            "Container sets securityContext.privileged=true (CWE-250).",
        ),
        graph_rule(
            "FK002",
            "container-run-as-root",
            vec![LanguageId::Kubernetes, LanguageId::Helm],
            vec![250],
            FindingSeverity::Warning,
            "Workload container runs as root or sets runAsNonRoot=false (CWE-250).",
        ),
        graph_rule(
            "FK003",
            "mutable-latest-image-tag",
            vec![LanguageId::Kubernetes, LanguageId::Helm],
            vec![829],
            FindingSeverity::Warning,
            "Container image uses mutable ':latest' tag instead of immutable digest (CWE-829).",
        ),
        graph_rule(
            "FK012",
            "pod-bound-to-secret-reader-role",
            vec![LanguageId::Kubernetes, LanguageId::Helm],
            vec![250, 269],
            FindingSeverity::Error,
            "Workload ServiceAccount is bound to a Role/ClusterRole granting secrets access with automountServiceAccountToken enabled (CWE-250, CWE-269).",
        ),
        graph_rule(
            "FK014",
            "workload-missing-network-policy",
            vec![LanguageId::Kubernetes, LanguageId::Helm],
            vec![284],
            FindingSeverity::Note,
            "Deployment unit workload has no matching NetworkPolicy podSelector (CWE-284).",
        ),
        // Terraform / HCL2 (`FH*`)
        graph_rule(
            "FH001",
            "terraform-open-security-group",
            vec![LanguageId::Terraform],
            vec![284],
            FindingSeverity::Error,
            "Security group ingress rule allows unrestricted 0.0.0.0/0 access (CWE-284).",
        ),
        graph_rule(
            "FH002",
            "terraform-public-s3-bucket",
            vec![LanguageId::Terraform],
            vec![732],
            FindingSeverity::Error,
            "S3 bucket grants public-read or public-read-write ACL (CWE-732).",
        ),
        graph_rule(
            "FH003",
            "terraform-wildcard-iam-policy",
            vec![LanguageId::Terraform],
            vec![269],
            FindingSeverity::Error,
            "IAM policy grants wildcard Action/Resource '*' privileges (CWE-269).",
        ),
        // Dockerfile (`FD*`)
        graph_rule(
            "FD001",
            "dockerfile-final-stage-root",
            vec![LanguageId::Dockerfile],
            vec![250],
            FindingSeverity::Warning,
            "Final Dockerfile runtime stage runs as root without dropping privileges via USER (CWE-250).",
        ),
        graph_rule(
            "FD002",
            "dockerfile-latest-base-image",
            vec![LanguageId::Dockerfile],
            vec![829],
            FindingSeverity::Warning,
            "Dockerfile FROM uses mutable ':latest' tag without pinned digest (CWE-829).",
        ),
        graph_rule(
            "FD003",
            "dockerfile-secret-in-arg-or-env",
            vec![LanguageId::Dockerfile],
            vec![798],
            FindingSeverity::Error,
            "Sensitive secret/token passed via Dockerfile ARG or ENV persists in image metadata (CWE-798).",
        ),
        graph_rule(
            "FD004",
            "dockerfile-curl-pipe-shell",
            vec![LanguageId::Dockerfile],
            vec![829],
            FindingSeverity::Error,
            "Dockerfile downloads and pipes remote script directly into shell without integrity check (CWE-829).",
        ),
        // Meta (`FM*`)
        graph_rule(
            "FM001",
            "invalid-suppression",
            vec![
                LanguageId::Java,
                LanguageId::Go,
                LanguageId::Rust,
                LanguageId::TypeScript,
                LanguageId::Python,
                LanguageId::Kubernetes,
                LanguageId::Helm,
                LanguageId::Terraform,
                LanguageId::Dockerfile,
            ],
            vec![710],
            FindingSeverity::Warning,
            "Invalid or unjustified inline suppression directive.",
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn taint_rule(
    id: &str,
    name: &str,
    languages: Vec<LanguageId>,
    cwe_ids: Vec<u32>,
    severity: FindingSeverity,
    message: &str,
    source_models: Vec<SourceModelId>,
    sink_models: Vec<SinkModelId>,
    sanitizer_mask: u64,
) -> CompiledRule {
    CompiledRule {
        id: RuleId::new(id),
        name: name.into(),
        languages,
        cwe_ids,
        severity,
        message: message.into(),
        mode: RuleMode::Taint {
            source_models,
            sink_models,
            required_labels: 1,
            sanitizer_mask,
        },
        pattern_expr: None,
        rule_clause: None,
        dynamic_taint: None,
        regex_pattern: None,
        fix: None,
    }
}

fn graph_rule(
    id: &str,
    name: &str,
    languages: Vec<LanguageId>,
    cwe_ids: Vec<u32>,
    severity: FindingSeverity,
    message: &str,
) -> CompiledRule {
    CompiledRule {
        id: RuleId::new(id),
        name: name.into(),
        languages,
        cwe_ids,
        severity,
        message: message.into(),
        mode: RuleMode::Graph,
        pattern_expr: None,
        rule_clause: None,
        dynamic_taint: None,
        regex_pattern: None,
        fix: None,
    }
}

fn assigned_lhs_ident(source: &str, expr_start: usize) -> Option<String> {
    let line_start = source[..expr_start.min(source.len())]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = source[line_start..expr_start.min(source.len())].trim();
    let before_eq = prefix
        .rsplit_once(":=")
        .or_else(|| prefix.rsplit_once('='))
        .map(|(l, _)| l.trim())?;
    let ident = before_eq
        .split_whitespace()
        .last()?
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if ident.is_empty() {
        None
    } else {
        Some(ident.to_string())
    }
}

/// Evaluates regex-based search rules against normalized source lines using `PrefilterIndex`
/// (or brute-force bypass when `disable_prefilter == true` for Gate 4).
pub fn run_search_rules(
    pack: &CompiledRulePack,
    prefilter: &PrefilterIndex,
    lang: LanguageId,
    source: &str,
    disable_prefilter: bool,
) -> Vec<(RuleId, usize, usize)> {
    let candidates: DetSet<RuleId> = if disable_prefilter {
        pack.rules
            .iter()
            .filter(|r| r.languages.contains(&lang))
            .map(|r| r.id.clone())
            .collect()
    } else {
        prefilter.candidate_rules(source.as_bytes())
    };

    let mut matches = Vec::new();
    for rule in &pack.rules {
        if !rule.languages.contains(&lang) || !candidates.contains(&rule.id) {
            continue;
        }
        if let Some(ref pat) = rule.regex_pattern
            && let Ok(re) = regex::Regex::new(pat)
        {
            for m in re.find_iter(source) {
                matches.push((rule.id.clone(), m.start(), m.end()));
            }
        } else if let Some(ref expr) = rule.pattern_expr
            && expr.matches_text(source)
        {
            matches.push((rule.id.clone(), 0, source.len().min(1)));
        }
    }
    let _ = AhoCorasick::new::<_, &str>([]);
    matches
}
