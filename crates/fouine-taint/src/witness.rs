#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use fouine_core::{
    AnchorOrdinal, CallableId, ContentDigest, DetMap, DetSet, LineIndex, RepoPath, RuleId,
    SinkModelId, SourceModelId, SpanRegion, SuppressionRecord,
};
use fouine_ir::{
    CallableSummary, FindingDependencies, FindingDependencyKind, LabelBitSet, LanguageId,
    OriginSpan, SanitizerBitSet, SummaryOrigin, SummaryTarget, UnitFacts,
};

use crate::{SymbolGraph, TaintSolveOutput};

/// The primary effect of a finding, independent of its severity and source.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Concern {
    Security,
    Reliability,
    Performance,
    Maintainability,
    Unclassified,
}

impl Concern {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Reliability => "reliability",
            Self::Performance => "performance",
            Self::Maintainability => "maintainability",
            Self::Unclassified => "unclassified",
        }
    }

    pub fn label(self, rich: bool) -> &'static str {
        match (self, rich) {
            (Self::Security, true) => "🛡️ Security",
            (Self::Reliability, true) => "🔧 Reliability",
            (Self::Performance, true) => "⚡ Performance",
            (Self::Maintainability, true) => "🧹 Maintainability",
            (Self::Security, false) => "Security",
            (Self::Reliability, false) => "Reliability",
            (Self::Performance, false) => "Performance",
            (Self::Maintainability, false) => "Maintainability",
            (Self::Unclassified, _) => "Unclassified",
        }
    }
}

pub type RuleMetadata = DetMap<String, (String, Vec<u32>, FindingSeverity, Concern)>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Error,
    Warning,
    Note,
}

impl FindingSeverity {
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }

    pub fn security_severity(self) -> &'static str {
        match self {
            Self::Error => "8.8",
            Self::Warning => "6.1",
            Self::Note => "3.1",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeFlowStepKind {
    Source,
    Propagator,
    Call,
    Return,
    Sink,
}

impl CodeFlowStepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Propagator => "propagator",
            Self::Call => "call",
            Self::Return => "return",
            Self::Sink => "sink",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct CodeFlowStep {
    pub path: RepoPath,
    pub region: SpanRegion,
    pub message: String,
    pub nesting_level: u32,
    pub kind: CodeFlowStepKind,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct InSourceSuppression {
    pub justification: String,
    #[serde(default)]
    pub external: bool,
}

impl InSourceSuppression {
    pub fn in_source(justification: impl Into<String>) -> Self {
        Self {
            justification: justification.into(),
            external: false,
        }
    }

    pub fn external(justification: impl Into<String>) -> Self {
        Self {
            justification: justification.into(),
            external: true,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct TaintRuleSpec {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub languages: Vec<fouine_ir::LanguageId>,
    pub concern: Concern,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub message: String,
    pub source_models: DetSet<SourceModelId>,
    pub sink_models: DetSet<SinkModelId>,
    pub required_labels: LabelBitSet,
    pub sanitizer_mask: SanitizerBitSet,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub concern: Concern,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub message: String,
    pub path: RepoPath,
    pub region: SpanRegion,
    pub match_based_id: String,
    pub flow_hash: Option<String>,
    pub code_flow: Vec<CodeFlowStep>,
    pub suppression: Option<InSourceSuppression>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<FindingDependencies>,
}

/// Move-resilient `matchBasedId/v1` fingerprint (`ADR-010 §3.1`):
/// strictly excludes line numbers!
pub fn compute_match_based_id(
    path: &RepoPath,
    rule_id: &str,
    enclosing_callable_qname: &str,
    normalized_tokens: &str,
    occurrence_ordinal: u32,
) -> String {
    ContentDigest::hash(
        "fouine.fp.v1",
        &[
            path.as_str().as_bytes(),
            rule_id.as_bytes(),
            enclosing_callable_qname.as_bytes(),
            normalized_tokens.as_bytes(),
            &occurrence_ordinal.to_be_bytes(),
        ],
    )
    .to_hex()
}

/// Cross-file `hibou/flowHash/v1` partial fingerprint (`ADR-010 §3.2`).
pub fn compute_flow_hash(
    rule_id: &str,
    src_path: &RepoPath,
    src_qname: &str,
    src_token: &str,
    sink_path: &RepoPath,
    sink_qname: &str,
    sink_token: &str,
) -> String {
    ContentDigest::hash(
        "fouine.flow.v1",
        &[
            rule_id.as_bytes(),
            src_path.as_str().as_bytes(),
            src_qname.as_bytes(),
            src_token.as_bytes(),
            sink_path.as_str().as_bytes(),
            sink_qname.as_bytes(),
            sink_token.as_bytes(),
        ],
    )
    .to_hex()
}

/// Lazy witness stitcher (`ADR-004 §4`): materializes line/column spans and multi-file
/// `codeFlows` ONLY for firing `(Source, Sink)` pairs!
pub fn stitch_findings(
    units: &[UnitFacts],
    sources_by_path: &DetMap<RepoPath, String>,
    graph: &SymbolGraph,
    solved: &TaintSolveOutput,
    rules: &[TaintRuleSpec],
    ast_rule_meta: &RuleMetadata,
) -> Vec<Finding> {
    let units_by_path: DetMap<RepoPath, &UnitFacts> =
        units.iter().map(|u| (u.path.clone(), u)).collect();
    let mut line_indexes: DetMap<RepoPath, LineIndex> = DetMap::new();

    let mut findings: Vec<Finding> = Vec::new();
    let mut fp_occurrences: DetMap<(RepoPath, String, String, String), u32> = DetMap::new();

    for (cid, summary) in &solved.summaries {
        let Some((callable_path, ir)) = graph.callables.get(cid) else {
            continue;
        };
        let Some(unit) = units_by_path.get(callable_path) else {
            continue;
        };

        for ((origin, target), cond) in &summary.edges {
            let (
                SummaryOrigin::Source(src_model, src_cid, src_anc),
                SummaryTarget::Sink(sink_model, _, sink_cid, sink_anc),
            ) = (origin, target)
            else {
                continue;
            };

            for rule in rules {
                if !LanguageId::rule_matches_unit(
                    &rule.languages,
                    unit.language,
                    Some(unit.path.as_str()),
                ) {
                    continue;
                }
                if !rule.source_models.contains(src_model) || !rule.sink_models.contains(sink_model)
                {
                    continue;
                }
                if !rule.required_labels.is_empty() && !cond.labels.intersects(rule.required_labels)
                {
                    continue;
                }
                if cond.sanitized_by.intersects(rule.sanitizer_mask) {
                    continue;
                }

                ensure_line_index(callable_path, sources_by_path, &mut line_indexes);
                let (sink_path, sink_qname, sink_region, sink_token, flow_steps, src_info) =
                    reconstruct_witness(
                        *cid,
                        callable_path,
                        &ir.qualified_name,
                        *src_cid,
                        *src_anc,
                        *sink_model,
                        *sink_cid,
                        *sink_anc,
                        cond,
                        graph,
                        &solved.summaries,
                        &units_by_path,
                        sources_by_path,
                        &mut line_indexes,
                    );
                if !rule.languages.is_empty()
                    && let Some(sink_unit) = units_by_path.get(&sink_path)
                    && !LanguageId::rule_matches_unit(
                        &rule.languages,
                        sink_unit.language,
                        Some(sink_unit.path.as_str()),
                    )
                {
                    continue;
                }

                let occ_key = (
                    sink_path.clone(),
                    rule.rule_id.as_str().to_string(),
                    sink_qname.clone(),
                    sink_token.clone(),
                );
                let occ = fp_occurrences.entry(occ_key).or_insert(0);
                let current_occ = *occ;
                *occ += 1;

                let match_based_id = compute_match_based_id(
                    &sink_path,
                    rule.rule_id.as_str(),
                    &sink_qname,
                    &sink_token,
                    current_occ,
                );
                let flow_hash = Some(compute_flow_hash(
                    rule.rule_id.as_str(),
                    &src_info.0,
                    &src_info.1,
                    &src_info.2,
                    &sink_path,
                    &sink_qname,
                    &sink_token,
                ));

                let sink_unit = units_by_path.get(&sink_path).copied().unwrap_or(unit);
                let suppression = match_suppression(
                    &sink_unit.suppressions,
                    rule.rule_id.as_str(),
                    sink_region.start_line,
                )
                .or_else(|| {
                    if let Some(call_anc) = cond.via_call
                        && let Some(span) = unit.spans.get(*cid, call_anc)
                        && let Some(reg) = line_indexes.get(callable_path).and_then(|idx| {
                            idx.region(span.start_byte as usize, span.end_byte as usize)
                        })
                    {
                        match_suppression(&unit.suppressions, rule.rule_id.as_str(), reg.start_line)
                    } else {
                        None
                    }
                });

                let mut dep_files = vec![sink_path.clone()];
                for step in &flow_steps {
                    if !dep_files.contains(&step.path) {
                        dep_files.push(step.path.clone());
                    }
                }
                dep_files.sort();
                dep_files.dedup();
                findings.push(Finding {
                    rule_id: rule.rule_id.clone(),
                    rule_name: rule.rule_name.clone(),
                    concern: rule.concern,
                    cwe_ids: rule.cwe_ids.clone(),
                    severity: rule.severity,
                    message: rule.message.clone(),
                    path: sink_path,
                    region: sink_region,
                    match_based_id,
                    flow_hash,
                    code_flow: flow_steps,
                    suppression,
                    dependencies: Some(FindingDependencies {
                        scope: FindingDependencyKind::Workspace,
                        scope_path: None,
                        files: dep_files,
                    }),
                });
            }
        }
    }

    for unit in units {
        if unit.ast_findings.is_empty() && unit.invalid_suppression_lines.is_empty() {
            continue;
        }
        if !unit.ast_findings.is_empty() {
            if !line_indexes.contains_key(&unit.path)
                && let Some(src) = sources_by_path.get(&unit.path)
            {
                line_indexes.insert(unit.path.clone(), LineIndex::new(src.as_bytes()));
            }
            for cand in &unit.ast_findings {
                if let Some(ref origin) = cand.origin {
                    let paths = std::iter::once(&origin.template_span.path)
                        .chain(origin.value_origin.iter().map(|v| &v.path))
                        .chain(origin.helper_chain.iter().map(|h| &h.path));
                    for p in paths {
                        if !line_indexes.contains_key(p)
                            && let Some(src) = sources_by_path.get(p)
                        {
                            line_indexes.insert(p.clone(), LineIndex::new(src.as_bytes()));
                        }
                    }
                }
            }
        }
        let line_idx = line_indexes.get(&unit.path);
        if !unit.ast_findings.is_empty() && line_idx.is_none() {
            continue;
        }

        for cand in &unit.ast_findings {
            let line_idx = line_idx.expect("checked Some above");
            let (rule_name, cwe_ids, severity, concern) = ast_rule_meta
                .get(&cand.rule_id)
                .cloned()
                .unwrap_or_else(|| {
                    (
                        cand.rule_id.clone(),
                        Vec::new(),
                        FindingSeverity::Warning,
                        Concern::Unclassified,
                    )
                });

            let region = line_idx
                .region(cand.span.start_byte as usize, cand.span.end_byte as usize)
                .unwrap_or(SpanRegion {
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 1,
                });

            let occ_key = (
                unit.path.clone(),
                cand.rule_id.clone(),
                cand.callable_qname.clone(),
                cand.normalized_match.clone(),
            );
            let occ = fp_occurrences.entry(occ_key).or_insert(0);
            let current_occ = *occ;
            *occ += 1;

            let match_based_id = compute_match_based_id(
                &unit.path,
                &cand.rule_id,
                &cand.callable_qname,
                &cand.normalized_match,
                current_occ,
            );

            let code_flow = cand
                .origin
                .as_ref()
                .map(|origin| origin_span_to_code_flow(origin, &line_indexes))
                .unwrap_or_default();

            let suppression =
                match_suppression(&unit.suppressions, &cand.rule_id, region.start_line);

            let dependencies = cand.dependencies.clone().unwrap_or_else(|| {
                let mut files = vec![unit.path.clone()];
                if let Some(ref origin) = cand.origin {
                    if !files.contains(&origin.template_span.path) {
                        files.push(origin.template_span.path.clone());
                    }
                    if let Some(ref vo) = origin.value_origin
                        && !files.contains(&vo.path)
                    {
                        files.push(vo.path.clone());
                    }
                    for hc in &origin.helper_chain {
                        if !files.contains(&hc.path) {
                            files.push(hc.path.clone());
                        }
                    }
                }
                files.sort();
                files.dedup();
                FindingDependencies {
                    scope: FindingDependencyKind::File,
                    scope_path: None,
                    files,
                }
            });

            findings.push(Finding {
                rule_id: RuleId::new(cand.rule_id.clone()),
                rule_name,
                concern,
                cwe_ids,
                severity,
                message: cand.message.clone(),
                path: unit.path.clone(),
                region,
                match_based_id,
                flow_hash: None,
                code_flow,
                suppression,
                dependencies: Some(dependencies),
            });
        }

        for (line, msg) in &unit.invalid_suppression_lines {
            let region = SpanRegion {
                start_line: *line,
                start_column: 1,
                end_line: *line,
                end_column: 1,
            };
            let fp = compute_match_based_id(&unit.path, "H-META-001", "<file>", msg, *line);
            findings.push(Finding {
                rule_id: RuleId::new("H-META-001"),
                rule_name: "invalid-suppression".into(),
                concern: Concern::Unclassified,
                cwe_ids: vec![],
                severity: FindingSeverity::Warning,
                message: msg.clone(),
                path: unit.path.clone(),
                region,
                match_based_id: fp,
                flow_hash: None,
                code_flow: Vec::new(),
                suppression: None,
                dependencies: Some(FindingDependencies {
                    scope: FindingDependencyKind::File,
                    scope_path: None,
                    files: vec![unit.path.clone()],
                }),
            });
        }
    }

    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.region.cmp(&b.region))
            .then_with(|| a.code_flow.len().cmp(&b.code_flow.len()))
            .then_with(|| a.match_based_id.cmp(&b.match_based_id))
    });
    // Canonical deterministic deduplication keeping the shortest witness per (rule, path, region) (`ADR-004 §4.3`).
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.path == b.path && a.region == b.region);
    findings
}

fn origin_span_to_code_flow(
    origin: &OriginSpan,
    line_indexes: &DetMap<RepoPath, LineIndex>,
) -> Vec<CodeFlowStep> {
    let mut steps = Vec::new();
    let resolve_reg = |path: &RepoPath, span: fouine_ir::SourceSpan| -> SpanRegion {
        line_indexes
            .get(path)
            .and_then(|idx| idx.region(span.start_byte as usize, span.end_byte as usize))
            .unwrap_or(SpanRegion {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 1,
            })
    };

    if let Some(val_origin) = &origin.value_origin {
        steps.push(CodeFlowStep {
            path: val_origin.path.clone(),
            region: resolve_reg(&val_origin.path, val_origin.span),
            message: "IaC value defined here".into(),
            nesting_level: 0,
            kind: CodeFlowStepKind::Source,
        });
    }
    for helper in &origin.helper_chain {
        steps.push(CodeFlowStep {
            path: helper.path.clone(),
            region: resolve_reg(&helper.path, helper.span),
            message: "Expanded via template helper".into(),
            nesting_level: 1,
            kind: CodeFlowStepKind::Propagator,
        });
    }
    steps.push(CodeFlowStep {
        path: origin.template_span.path.clone(),
        region: resolve_reg(&origin.template_span.path, origin.template_span.span),
        message: "Rendered manifest configuration".into(),
        nesting_level: 1,
        kind: CodeFlowStepKind::Sink,
    });
    steps
}

fn ensure_line_index(
    path: &RepoPath,
    sources_by_path: &DetMap<RepoPath, String>,
    line_indexes: &mut DetMap<RepoPath, LineIndex>,
) {
    if !line_indexes.contains_key(path)
        && let Some(src) = sources_by_path.get(path)
    {
        line_indexes.insert(path.clone(), LineIndex::new(src.as_bytes()));
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn reconstruct_witness(
    root_cid: CallableId,
    root_path: &RepoPath,
    root_qname: &str,
    src_cid: CallableId,
    src_anc: AnchorOrdinal,
    sink_model: SinkModelId,
    sink_cid: CallableId,
    sink_anc: AnchorOrdinal,
    cond: &fouine_ir::FlowCondition,
    graph: &SymbolGraph,
    summaries: &DetMap<CallableId, CallableSummary>,
    units_by_path: &DetMap<RepoPath, &UnitFacts>,
    sources_by_path: &DetMap<RepoPath, String>,
    line_indexes: &mut DetMap<RepoPath, LineIndex>,
) -> (
    RepoPath,
    String,
    SpanRegion,
    String,
    Vec<CodeFlowStep>,
    (RepoPath, String, String),
) {
    let default_region = SpanRegion {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
    };

    let mut lookup_anchor =
        |cid: CallableId, anc: AnchorOrdinal| -> Option<(RepoPath, String, SpanRegion, String)> {
            let (path, ir) = graph.callables.get(&cid)?;
            let unit = units_by_path.get(path)?;
            let span = unit.spans.get(cid, anc)?;
            ensure_line_index(path, sources_by_path, line_indexes);
            let reg = line_indexes
                .get(path)
                .and_then(|idx| idx.region(span.start_byte as usize, span.end_byte as usize))
                .unwrap_or(default_region);
            let tok = unit.spans.token(cid, anc).to_string();
            Some((path.clone(), ir.qualified_name.clone(), reg, tok))
        };

    let mut steps = Vec::new();

    let (src_path, src_qname, src_reg, src_tok) = lookup_anchor(src_cid, src_anc)
        .or_else(|| lookup_anchor(root_cid, src_anc))
        .or_else(|| {
            cond.via_callee
                .and_then(|callee| lookup_anchor(callee, src_anc))
        })
        .unwrap_or_else(|| {
            (
                root_path.clone(),
                root_qname.to_string(),
                default_region,
                String::new(),
            )
        });

    steps.push(CodeFlowStep {
        path: src_path.clone(),
        region: src_reg,
        message: format!("Taint source in {src_qname}"),
        nesting_level: 0,
        kind: CodeFlowStepKind::Source,
    });

    let mut cur_cid = root_cid;
    let mut visited = DetSet::new();
    visited.insert(cur_cid);
    let mut next_call = cond.via_call;
    let mut next_callee = cond.via_callee;
    let mut depth = 0u32;

    if root_cid == sink_cid && src_cid != root_cid {
        // Source came from an upstream helper returned into `root_cid`, which directly invokes the sink.
        if let Some(call_anc) = cond.via_call
            && let Some((c_path, c_qname, c_reg, _)) = lookup_anchor(root_cid, call_anc)
        {
            steps.push(CodeFlowStep {
                path: c_path,
                region: c_reg,
                message: format!("Receives tainted value in {c_qname}"),
                nesting_level: 0,
                kind: CodeFlowStepKind::Return,
            });
        }
    } else {
        while let Some(callee_cid) = next_callee {
            if cur_cid == sink_cid || depth >= 32 || !visited.insert(callee_cid) {
                break;
            }
            if let Some(call_anc) = next_call
                && let Some((c_path, c_qname, c_reg, _)) = lookup_anchor(cur_cid, call_anc)
            {
                steps.push(CodeFlowStep {
                    path: c_path,
                    region: c_reg,
                    message: format!("Calls downstream helper from {c_qname}"),
                    nesting_level: depth,
                    kind: CodeFlowStepKind::Call,
                });
            }
            depth += 1;

            let mut deeper = (None, None);
            if callee_cid != sink_cid
                && let Some(csum) = summaries.get(&callee_cid)
            {
                for ((_, target), edge_cond) in &csum.edges {
                    if matches!(
                        target,
                        SummaryTarget::Sink(m, _, sc, a)
                            if *m == sink_model && *sc == sink_cid && *a == sink_anc
                    ) && edge_cond.via_callee.is_some()
                    {
                        deeper = (edge_cond.via_call, edge_cond.via_callee);
                        break;
                    }
                }
            }
            cur_cid = callee_cid;
            next_call = deeper.0;
            next_callee = deeper.1;
        }
    }

    let final_sink =
        lookup_anchor(sink_cid, sink_anc).or_else(|| lookup_anchor(root_cid, sink_anc));
    let (sink_path, sink_qname, sink_reg, sink_tok) = final_sink.unwrap_or_else(|| {
        (
            root_path.clone(),
            root_qname.to_string(),
            default_region,
            String::new(),
        )
    });

    steps.push(CodeFlowStep {
        path: sink_path.clone(),
        region: sink_reg,
        message: format!("Taint reaches sink in {sink_qname}"),
        nesting_level: depth,
        kind: CodeFlowStepKind::Sink,
    });

    (
        sink_path,
        sink_qname,
        sink_reg,
        sink_tok,
        steps,
        (src_path, src_qname, src_tok),
    )
}

pub fn match_suppression(
    records: &[SuppressionRecord],
    rule_id: &str,
    target_line: u32,
) -> Option<InSourceSuppression> {
    for rec in records {
        if rec.target_line == target_line && rec.rule_ids.iter().any(|r| r.as_str() == rule_id) {
            return Some(InSourceSuppression::in_source(rec.justification.clone()));
        }
    }
    None
}
