#![forbid(unsafe_code)]

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceNode, SourceSpan, SpanTable, UnitFacts,
};

#[derive(Clone, Debug)]
struct DockerStage {
    name: String,
    base_image: String,
    from_span: SourceSpan,
    user: Option<String>,
}

/// Multi-stage Dockerfile / Containerfile DAG extractor (`ADR-008 §4`, `ADR-014`):
/// Extracts `DockerStage` and `DockerInstruction` `ResourceNode`s with zero hardcoded rule IDs.
pub fn analyze_dockerfile(
    path: &RepoPath,
    src: &str,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    analyze_dockerfile_with_limits(path, src, FuelLimits::default(), known_rule_ids)
}

pub fn analyze_dockerfile_with_limits(
    path: &RepoPath,
    src: &str,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let sup = extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
    let mut unit = UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Dockerfile,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: sup.records,
        invalid_suppression_lines: sup
            .invalid_notices
            .into_iter()
            .map(|n| (n.line, n.message))
            .collect(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    };

    let mut stages: Vec<DockerStage> = Vec::new();
    let mut aliases: DetMap<String, usize> = DetMap::new();
    let mut offset = 0usize;
    let mut instr_ordinal = 0usize;
    let mut truncated = false;

    for raw_line in src.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim();
        let content = raw_line.trim_end_matches(['\r', '\n']);
        let span = SourceSpan::new(offset as u32, (offset + content.len()) as u32);
        offset += line_len;

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(instr_raw) = parts.next() else {
            continue;
        };
        let instr = instr_raw.to_ascii_uppercase();
        let rest: Vec<&str> = parts.collect();

        match instr.as_str() {
            "FROM" => {
                let mut idx = 0;
                while idx < rest.len() && rest[idx].starts_with("--") {
                    idx += 1;
                }
                let base_image = rest.get(idx).copied().unwrap_or("").to_string();
                let base_lower = base_image.to_ascii_lowercase();
                let explicit_alias = if rest
                    .get(idx + 1)
                    .is_some_and(|word| word.eq_ignore_ascii_case("AS"))
                {
                    rest.get(idx + 2).copied()
                } else {
                    None
                };
                // Guard against self-referential alias (`FROM foo AS foo`).
                let is_self_alias =
                    explicit_alias.is_some_and(|alias| alias.to_ascii_lowercase() == base_lower);
                let inherited_user = if is_self_alias {
                    None
                } else {
                    aliases
                        .get(&base_lower)
                        .and_then(|&index| stages[index].user.clone())
                };
                // Only explicit aliases participate in FROM resolution.
                let stage_name = if let Some(alias) = explicit_alias {
                    aliases.insert(alias.to_ascii_lowercase(), stages.len());
                    alias.to_string()
                } else {
                    format!("stage_{}", stages.len())
                };
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                stages.push(DockerStage {
                    name: stage_name,
                    base_image,
                    from_span: span,
                    user: inherited_user,
                });
            }
            "USER" => {
                if let Some(u) = rest.first()
                    && let Some(cur) = stages.last_mut()
                {
                    cur.user = Some((*u).to_string());
                }
            }
            _ => {
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                // Pure raw Dockerfile instruction extraction: all security predicates live in YAML rules!
                let joined = rest.join(" ");
                let stage_label = stages
                    .last()
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "0".into());
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                attrs.insert("args".into(), joined);
                attrs.insert("stage".into(), stage_label.clone());
                instr_ordinal += 1;
                // Rule messages interpolate {name}. Never include instruction
                // arguments here, even for custom rules and non-secret checks.
                let node_name = format!("{instr}:{instr_ordinal}");
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: node_name,
                    namespace: None,
                    deployment_unit: Some(path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: None,
                        helper_chain: Vec::new(),
                    }),
                });
            }
        }
    }

    let stage_count = stages.len();
    for (idx, stage) in stages.iter().enumerate() {
        if unit.resources.len() >= limits.max_graph_nodes {
            truncated = true;
            break;
        }
        let is_final = idx + 1 == stage_count;
        let mut attrs = DetMap::new();
        attrs.insert("base_image".into(), stage.base_image.clone());
        attrs.insert("is_final_stage".into(), is_final.to_string());
        attrs.insert("user".into(), stage.user.clone().unwrap_or_default());
        unit.resources.push(ResourceNode {
            id: format!("stage:{}", stage.name),
            kind: "DockerStage".into(),
            name: stage.name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin: Some(OriginSpan {
                template_span: FileSpan {
                    path: path.clone(),
                    span: stage.from_span,
                },
                value_origin: None,
                helper_chain: Vec::new(),
            }),
        });
    }

    if truncated {
        unit.boundary_notices.push((
            DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
            format!(
                "Dockerfile graph node limit exceeded ({})",
                limits.max_graph_nodes
            ),
        ));
    }

    unit
}
