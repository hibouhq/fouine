#![forbid(unsafe_code)]

//! Declarative IaC `GraphRule` compiler and evaluator (`ADR-007 §4`, `ADR-008`, `ADR-014 §2.3`).
//! Evaluates `kind: GraphRule` YAML specifications over `UnitFacts.resources` (`ResourceNode` +
//! `ResourceEdge` + `OriginSpan`) with zero hardcoded rule IDs in Rust.

use serde::{Deserialize, Serialize};

use fouine_core::{DetMap, DiagnosticCode, RuleId};
use fouine_ir::{AstFindingCandidate, LanguageId, OriginSpan, ResourceNode, SourceSpan, UnitFacts};

use crate::RuleCompileError;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrOp {
    Eq,
    Ne,
    Contains,
    NotContains,
    ContainsAny,
    StartsWith,
    EndsWith,
    In,
    Exists,
    Regex,
    NotRegex,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttrPredicate {
    pub attr: String,
    pub op: AttrOp,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub values: Vec<String>,
}

impl AttrPredicate {
    pub fn matches(&self, attrs: &DetMap<String, String>) -> bool {
        let actual = attrs.get(&self.attr).map(String::as_str);
        match self.op {
            AttrOp::Eq => actual == Some(self.value.as_str()),
            AttrOp::Ne => actual != Some(self.value.as_str()),
            AttrOp::Contains => actual.is_some_and(|v| v.contains(self.value.as_str())),
            AttrOp::NotContains => actual.is_none_or(|v| !v.contains(self.value.as_str())),
            AttrOp::ContainsAny => {
                actual.is_some_and(|v| self.values.iter().any(|needle| v.contains(needle.as_str())))
            }
            AttrOp::StartsWith => actual.is_some_and(|v| v.starts_with(self.value.as_str())),
            AttrOp::EndsWith => actual.is_some_and(|v| v.ends_with(self.value.as_str())),
            AttrOp::In => actual.is_some_and(|v| self.values.iter().any(|item| item == v)),
            AttrOp::Exists => {
                let want_present = self.value != "false";
                actual.is_some() == want_present
            }
            AttrOp::Regex => actual
                .is_some_and(|v| regex::Regex::new(&self.value).is_ok_and(|re| re.is_match(v))),
            AttrOp::NotRegex => actual
                .is_none_or(|v| regex::Regex::new(&self.value).is_ok_and(|re| !re.is_match(v))),
        }
    }
}

/// Cross-resource relational join (e.g. `Workload -> ServiceAccount <- RoleBinding -> Role`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GraphJoinSpec {
    pub via_edge: String,
    pub binding_kinds: Vec<String>,
    pub subject_edge: String,
    pub target_edge: String,
    pub target_kinds: Vec<String>,
    #[serde(default)]
    pub target_where: Vec<AttrPredicate>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GraphRuleSpec {
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub origin_attr: Option<String>,
    #[serde(default)]
    pub where_clauses: Vec<AttrPredicate>,
    #[serde(default)]
    pub where_any: Vec<AttrPredicate>,
    #[serde(default)]
    pub join: Option<GraphJoinSpec>,
}

pub fn compile_graph_rule_spec(
    file_label: &str,
    rule_id: &str,
    match_val: Option<&serde_json::Value>,
) -> Result<Option<GraphRuleSpec>, RuleCompileError> {
    let Some(m) = match_val else {
        return Ok(None);
    };

    let kinds = extract_string_list(m.get("kinds").or_else(|| m.get("kind")));
    let origin_attr = m
        .get("origin_attr")
        .and_then(|v| v.as_str())
        .map(String::from);
    let where_clauses = parse_predicates(file_label, rule_id, m.get("where"))?;
    let where_any = parse_predicates(file_label, rule_id, m.get("where_any"))?;

    let join = if let Some(j) = m.get("join") {
        let via_edge = req_str(file_label, rule_id, j, "via_edge")?;
        let binding_kinds = extract_string_list(j.get("binding_kinds"));
        let subject_edge = req_str(file_label, rule_id, j, "subject_edge")?;
        let target_edge = req_str(file_label, rule_id, j, "target_edge")?;
        let target_kinds = extract_string_list(j.get("target_kinds"));
        let target_where = parse_predicates(file_label, rule_id, j.get("target_where"))?;
        Some(GraphJoinSpec {
            via_edge,
            binding_kinds,
            subject_edge,
            target_edge,
            target_kinds,
            target_where,
        })
    } else {
        None
    };

    Ok(Some(GraphRuleSpec {
        kinds,
        origin_attr,
        where_clauses,
        where_any,
        join,
    }))
}

fn req_str(
    file_label: &str,
    rule_id: &str,
    obj: &serde_json::Value,
    key: &str,
) -> Result<String, RuleCompileError> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("GraphRule `{rule_id}` missing required field `{key}`"),
        })
}

fn parse_predicates(
    file_label: &str,
    rule_id: &str,
    val: Option<&serde_json::Value>,
) -> Result<Vec<AttrPredicate>, RuleCompileError> {
    let mut out = Vec::new();
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Ok(out);
    };
    for item in arr {
        let attr = req_str(file_label, rule_id, item, "attr")?;
        let op_str = item.get("op").and_then(|v| v.as_str()).unwrap_or("eq");
        let op = match op_str {
            "eq" | "==" => AttrOp::Eq,
            "ne" | "!=" => AttrOp::Ne,
            "contains" => AttrOp::Contains,
            "not_contains" => AttrOp::NotContains,
            "contains_any" => AttrOp::ContainsAny,
            "starts_with" => AttrOp::StartsWith,
            "ends_with" => AttrOp::EndsWith,
            "in" => AttrOp::In,
            "exists" => AttrOp::Exists,
            "regex" => AttrOp::Regex,
            "not_regex" => AttrOp::NotRegex,
            other => {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: file_label.into(),
                    message: format!("unsupported GraphRule predicate op `{other}` in `{rule_id}`"),
                });
            }
        };
        let value = item
            .get("value")
            .map(json_scalar_to_string)
            .unwrap_or_default();
        if matches!(op, AttrOp::Regex | AttrOp::NotRegex) {
            regex::Regex::new(&value).map_err(|e| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.into(),
                message: format!("invalid regex `{value}` in GraphRule `{rule_id}`: {e}"),
            })?;
        }
        let values = extract_string_list(item.get("values"));
        out.push(AttrPredicate {
            attr,
            op,
            value,
            values,
        });
    }
    Ok(out)
}

fn json_scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn extract_string_list(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

/// Evaluates all compiled declarative `GraphRule`s across `units`, appending `AstFindingCandidate`s
/// with full `OriginSpan` provenance (`values.yaml` / `tfvars` / `locals` dual-location `codeFlows`).
pub fn evaluate_graph_rules(
    units: &mut [UnitFacts],
    graph_rules: &[(RuleId, Vec<LanguageId>, String, &GraphRuleSpec)],
) {
    if graph_rules.is_empty() {
        return;
    }

    // Group resource references by `deployment_unit` for cross-resource joins (e.g. RBAC).
    let mut by_du: DetMap<String, Vec<ResourceNode>> = DetMap::new();
    let needs_join = graph_rules
        .iter()
        .any(|(_, _, _, spec)| spec.join.is_some());
    if needs_join {
        for unit in units.iter() {
            for res in &unit.resources {
                let du = res.deployment_unit.clone().unwrap_or_default();
                by_du.entry(du).or_default().push(res.clone());
            }
        }
    }

    for unit in units.iter_mut() {
        if unit.skipped.is_some() || unit.resources.is_empty() {
            continue;
        }
        for (rule_id, langs, msg_tpl, spec) in graph_rules {
            if !langs.contains(&unit.language) {
                continue;
            }
            for res in &unit.resources {
                if !spec.kinds.is_empty() && !spec.kinds.iter().any(|k| k == &res.kind) {
                    continue;
                }
                if !spec
                    .where_clauses
                    .iter()
                    .all(|p| p.matches(&res.attributes))
                {
                    continue;
                }
                if !spec.where_any.is_empty()
                    && !spec.where_any.iter().any(|p| p.matches(&res.attributes))
                {
                    continue;
                }
                if let Some(ref join_spec) = spec.join {
                    let du = res.deployment_unit.as_deref().unwrap_or("");
                    let Some(peers) = by_du.get(du) else {
                        continue;
                    };
                    if !matches_graph_join(res, join_spec, peers) {
                        continue;
                    }
                }

                let origin: Option<OriginSpan> = spec
                    .origin_attr
                    .as_deref()
                    .and_then(|k| res.attribute_origins.get(k).cloned())
                    .or_else(|| {
                        spec.where_clauses
                            .iter()
                            .chain(spec.where_any.iter())
                            .find_map(|w| res.attribute_origins.get(&w.attr).cloned())
                    })
                    .or_else(|| res.origin.clone());

                let span = origin
                    .as_ref()
                    .map(|o| o.template_span.span)
                    .unwrap_or_else(|| SourceSpan::new(0, 1));

                let rendered_msg = msg_tpl
                    .replace("{kind}", &res.kind)
                    .replace("{name}", &res.name)
                    .replace("{id}", &res.id);

                unit.ast_findings.push(AstFindingCandidate {
                    rule_id: rule_id.as_str().to_string(),
                    message: rendered_msg,
                    callable_qname: res.id.clone(),
                    span,
                    normalized_match: format!("{}:{}", rule_id.as_str(), res.id),
                    origin,
                });
            }
        }
        unit.ast_findings.sort();
        unit.ast_findings.dedup();
    }
}

fn matches_graph_join(
    source_res: &ResourceNode,
    join: &GraphJoinSpec,
    peers: &[ResourceNode],
) -> bool {
    for via in source_res
        .edges
        .iter()
        .filter(|e| e.relation == join.via_edge)
    {
        for binding in peers {
            if !join.binding_kinds.is_empty()
                && !join.binding_kinds.iter().any(|k| k == &binding.kind)
            {
                continue;
            }
            let binds_subj = binding
                .edges
                .iter()
                .any(|e| e.relation == join.subject_edge && e.target_name == via.target_name);
            if !binds_subj {
                continue;
            }
            for role_edge in binding
                .edges
                .iter()
                .filter(|e| e.relation == join.target_edge)
            {
                let target_ok = peers.iter().any(|t| {
                    (join.target_kinds.is_empty() || join.target_kinds.iter().any(|k| k == &t.kind))
                        && t.name == role_edge.target_name
                        && join.target_where.iter().all(|p| p.matches(&t.attributes))
                });
                if target_ok {
                    return true;
                }
            }
        }
    }
    false
}
