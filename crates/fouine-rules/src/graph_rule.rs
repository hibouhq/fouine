#![forbid(unsafe_code)]

//! Declarative IaC `GraphRule` compiler and evaluator (`ADR-007 §4`, `ADR-008`, `ADR-014 §2.3`).
//! Evaluates `kind: GraphRule` YAML specifications over `UnitFacts.resources` (`ResourceNode` +
//! `ResourceEdge` + `OriginSpan`) with zero hardcoded rule IDs in Rust.

use serde::{Deserialize, Serialize};

use fouine_core::{DetMap, DetSet, DiagnosticCode, FuelCounter, FuelLimits, RepoPath, RuleId};
use fouine_ir::{
    AstFindingCandidate, FindingDependencies, FindingDependencyKind, LanguageId, OriginSpan,
    ResourceEdge, ResourceNode, SourceSpan, UnitFacts,
};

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

// Scoped to one evaluation. Only predicates reached for this workspace compile.
type RegexCache<'a> = DetMap<&'a str, Option<regex::Regex>>;

impl AttrPredicate {
    pub fn matches(&self, attrs: &DetMap<String, String>) -> bool {
        self.matches_cached(attrs, &mut RegexCache::new())
    }

    fn matches_cached<'a>(
        &'a self,
        attrs: &DetMap<String, String>,
        cache: &mut RegexCache<'a>,
    ) -> bool {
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
            AttrOp::Regex | AttrOp::NotRegex => {
                let negative = self.op == AttrOp::NotRegex;
                let Some(value) = actual else {
                    return negative;
                };
                cache
                    .entry(&self.value)
                    .or_insert_with(|| regex::Regex::new(&self.value).ok())
                    .as_ref()
                    .is_some_and(|re| re.is_match(value) != negative)
            }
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

// A subject can be referenced by bindings in several namespaces. Resolve
// the subject and the target independently within the same deployment.
type ResourceKey<'a> = (Option<&'a str>, &'a str, Option<&'a str>, &'a str);

fn target_key<'a>(node: &'a ResourceNode, edge: &'a ResourceEdge) -> ResourceKey<'a> {
    (
        node.deployment_unit.as_deref(),
        &edge.target_kind,
        edge.target_namespace.as_deref(),
        &edge.target_name,
    )
}

#[derive(Default)]
struct JoinIndex<'a> {
    bindings: DetMap<(&'a str, ResourceKey<'a>), Vec<&'a ResourceNode>>,
    targets: DetMap<ResourceKey<'a>, Vec<&'a ResourceNode>>,
}

pub type GraphRuleView<'a> = (&'a RuleId, &'a [LanguageId], &'a str, &'a GraphRuleSpec);

/// Evaluates all compiled declarative `GraphRule`s across `units`, appending `AstFindingCandidate`s
/// with full `OriginSpan` provenance (`values.yaml` / `tfvars` / `locals` dual-location `codeFlows`).
pub fn evaluate_graph_rules(units: &mut [UnitFacts], graph_rules: &[GraphRuleView<'_>]) {
    evaluate_graph_rules_with_limits(units, graph_rules, FuelLimits::default());
}

/// Evaluates all compiled declarative `GraphRule`s across `units` under deterministic
/// `FuelLimits`, populating per-finding `FindingDependencies` and emitting
/// `fouine.boundary.graph_join_limit` if the join step budget is exhausted while preserving
/// already-proven positive findings.
pub fn evaluate_graph_rules_with_limits(
    units: &mut [UnitFacts],
    graph_rules: &[GraphRuleView<'_>],
    limits: FuelLimits,
) {
    if graph_rules.is_empty() {
        return;
    }

    let mut cache = RegexCache::new();
    let mut index = JoinIndex::default();
    let mut subject_edges = DetSet::new();
    let mut target_edges = DetSet::new();
    for join in graph_rules
        .iter()
        .filter_map(|(_, _, _, s)| s.join.as_ref())
    {
        subject_edges.insert(join.subject_edge.as_str());
        target_edges.insert(join.target_edge.as_str());
    }

    // Borrow graph facts and mutable output separately. No node clones or
    // extra copy of every finding, even when the workspace contains joins.
    let views: Vec<_> = units
        .iter_mut()
        .filter(|u| u.skipped.is_none() && !u.resources.is_empty())
        .map(|u| {
            (
                u.language,
                u.path.clone(),
                u.resources.as_slice(),
                &mut u.ast_findings,
                &mut u.boundary_notices,
            )
        })
        .collect();
    if !subject_edges.is_empty() {
        let mut wanted = DetSet::new();
        for res in views.iter().flat_map(|(_, _, nodes, _, _)| nodes.iter()) {
            for edge in &res.edges {
                if subject_edges.contains(edge.relation.as_str()) {
                    index
                        .bindings
                        .entry((&edge.relation, target_key(res, edge)))
                        .or_default()
                        .push(res);
                }
                if target_edges.contains(edge.relation.as_str()) {
                    wanted.insert(target_key(res, edge));
                }
            }
        }
        if !wanted.is_empty() {
            for res in views.iter().flat_map(|(_, _, nodes, _, _)| nodes.iter()) {
                let key = (
                    res.deployment_unit.as_deref(),
                    res.kind.as_str(),
                    res.namespace.as_deref(),
                    res.name.as_str(),
                );
                if wanted.contains(&key) {
                    index.targets.entry(key).or_default().push(res);
                }
            }
        }
    }

    // Dispatch by resource kind before evaluating predicates. Keep wildcard
    // rules separate so a large catalog never requires duplicating them.
    let mut by_kind = DetMap::<&str, Vec<_>>::new();
    let mut wildcard = Vec::new();
    for rule in graph_rules {
        if rule.3.kinds.is_empty() {
            wildcard.push(rule);
        } else {
            for kind in &rule.3.kinds {
                by_kind.entry(kind).or_default().push(rule);
            }
        }
    }
    let mut join_fuel = FuelCounter::new(limits.max_graph_join_steps as u64);
    let mut join_exhausted = false;
    for (language, unit_path, resources, findings, boundary_notices) in views {
        let already_exhausted = join_exhausted;
        for res in resources {
            let targeted = by_kind.get(res.kind.as_str()).into_iter().flatten();
            for &&(rule_id, langs, msg_tpl, spec) in targeted.chain(&wildcard) {
                if !langs.contains(&language) {
                    continue;
                }
                if !spec
                    .where_clauses
                    .iter()
                    .all(|p| p.matches_cached(&res.attributes, &mut cache))
                {
                    continue;
                }
                if !spec.where_any.is_empty()
                    && !spec
                        .where_any
                        .iter()
                        .any(|p| p.matches_cached(&res.attributes, &mut cache))
                {
                    continue;
                }
                if let Some(ref join_spec) = spec.join {
                    if join_exhausted {
                        continue;
                    }
                    match matches_graph_join(res, join_spec, &index, &mut cache, &mut join_fuel) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(()) => {
                            join_exhausted = true;
                            continue;
                        }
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

                let dependencies =
                    compute_iac_dependencies(language, &unit_path, res, spec, origin.as_ref());

                findings.push(AstFindingCandidate {
                    rule_id: rule_id.as_str().to_string(),
                    message: rendered_msg,
                    callable_qname: res.id.clone(),
                    span,
                    normalized_match: format!("{}:{}", rule_id.as_str(), res.id),
                    origin,
                    dependencies: Some(dependencies),
                });
            }
        }
        if join_exhausted && !already_exhausted {
            boundary_notices.push((
                DiagnosticCode::GraphJoinLimit.as_str().to_string(),
                "GraphRule join step budget exceeded".into(),
            ));
            boundary_notices.sort();
            boundary_notices.dedup();
        }
        findings.sort();
        findings.dedup();
        if language == LanguageId::Dockerfile && findings.len() > 1 {
            // Collapse findings emitted across multiple identical Bake/Compose build variants
            // while unioning every contributing dependency path for incremental cache invalidation.
            let mut merged: Vec<AstFindingCandidate> = Vec::with_capacity(findings.len());
            for cand in findings.drain(..) {
                let key_tpl = cand.origin.as_ref().map(|o| &o.template_span);
                let key_val = cand.origin.as_ref().and_then(|o| o.value_origin.as_ref());
                if let Some(prev) = merged.iter_mut().find(|p| {
                    p.rule_id == cand.rule_id
                        && p.span == cand.span
                        && p.origin.as_ref().map(|o| &o.template_span) == key_tpl
                        && p.origin.as_ref().and_then(|o| o.value_origin.as_ref()) == key_val
                }) {
                    if let (Some(prev_deps), Some(cand_deps)) =
                        (prev.dependencies.as_mut(), cand.dependencies)
                    {
                        for f in cand_deps.files {
                            if !prev_deps.files.contains(&f) {
                                prev_deps.files.push(f);
                            }
                        }
                        prev_deps.files.sort();
                        if prev_deps.files.len() > 1 {
                            prev_deps.scope = FindingDependencyKind::Workspace;
                        }
                    }
                } else {
                    merged.push(cand);
                }
            }
            *findings = merged;
        }
    }
}

fn compute_iac_dependencies(
    language: LanguageId,
    unit_path: &RepoPath,
    res: &ResourceNode,
    spec: &GraphRuleSpec,
    origin: Option<&OriginSpan>,
) -> FindingDependencies {
    let mut files: Vec<RepoPath> = vec![unit_path.clone()];
    if let Some(orig) = origin {
        if !files.contains(&orig.template_span.path) {
            files.push(orig.template_span.path.clone());
        }
        if let Some(ref vo) = orig.value_origin
            && !files.contains(&vo.path)
        {
            files.push(vo.path.clone());
        }
        for hc in &orig.helper_chain {
            if !files.contains(&hc.path) {
                files.push(hc.path.clone());
            }
        }
    }
    files.sort();
    files.dedup();

    let dep_unit = res.deployment_unit.as_deref().unwrap_or("");
    let is_kustomize = dep_unit.starts_with("kustomize:");
    let is_helm = language == LanguageId::Helm || dep_unit.starts_with("helm:");

    if language == LanguageId::Terraform
        || is_kustomize
        || (language == LanguageId::Dockerfile && files.len() > 1)
    {
        return FindingDependencies {
            scope: FindingDependencyKind::Workspace,
            scope_path: None,
            files,
        };
    }

    if is_helm {
        let s = unit_path.as_str();
        let chart_dir = if let Some((prefix, _)) = s.split_once("/templates/") {
            prefix.to_string()
        } else {
            String::new()
        };
        return FindingDependencies {
            scope: FindingDependencyKind::Directory,
            scope_path: Some(chart_dir),
            files,
        };
    }

    if language == LanguageId::Kubernetes {
        let cross_resource_attr = spec
            .where_clauses
            .iter()
            .chain(spec.where_any.iter())
            .any(|p| {
                matches!(
                    p.attr.as_str(),
                    "has_network_policy" | "missing_network_policy"
                )
            });
        let cross_file_origin = files.len() > 1;
        if spec.join.is_some() || cross_resource_attr || cross_file_origin {
            return FindingDependencies {
                scope: FindingDependencyKind::Directory,
                scope_path: Some(unit_path.parent().unwrap_or("").to_string()),
                files,
            };
        }
        return FindingDependencies {
            scope: FindingDependencyKind::File,
            scope_path: None,
            files: vec![unit_path.clone()],
        };
    }

    FindingDependencies {
        scope: FindingDependencyKind::File,
        scope_path: None,
        files: vec![unit_path.clone()],
    }
}

fn matches_graph_join<'a>(
    source_res: &ResourceNode,
    join: &'a GraphJoinSpec,
    index: &JoinIndex<'_>,
    cache: &mut RegexCache<'a>,
    fuel: &mut FuelCounter,
) -> Result<bool, ()> {
    for via in &source_res.edges {
        fuel.consume(1).map_err(|_| ())?;
        if via.relation != join.via_edge {
            continue;
        }
        let key = (join.subject_edge.as_str(), target_key(source_res, via));
        let Some(bindings) = index.bindings.get(&key) else {
            continue;
        };
        for binding in bindings {
            fuel.consume(1).map_err(|_| ())?;
            if !join.binding_kinds.is_empty()
                && !join.binding_kinds.iter().any(|k| k == &binding.kind)
            {
                continue;
            }
            for role_edge in &binding.edges {
                fuel.consume(1).map_err(|_| ())?;
                if role_edge.relation != join.target_edge {
                    continue;
                }
                if !join.target_kinds.is_empty()
                    && !join.target_kinds.contains(&role_edge.target_kind)
                {
                    continue;
                }
                let Some(targets) = index.targets.get(&target_key(binding, role_edge)) else {
                    continue;
                };
                for target in targets {
                    fuel.consume(1).map_err(|_| ())?;
                    if join
                        .target_where
                        .iter()
                        .all(|p| p.matches_cached(&target.attributes, cache))
                    {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}
