#![forbid(unsafe_code)]

use fouine_core::{
    ContentDigest, DetMap, DetSet, FileId, RepoPath, SuppressionPolicy, extract_suppressions,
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
    let mut stage_users: DetMap<String, Option<String>> = DetMap::new();
    let mut offset = 0usize;
    let mut instr_ordinal = 0usize;

    for raw_line in src.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim();
        let span = SourceSpan::new(offset as u32, (offset + line_len.saturating_sub(1)) as u32);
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
                let stage_name = if rest
                    .get(idx + 1)
                    .is_some_and(|w| w.eq_ignore_ascii_case("AS"))
                {
                    rest.get(idx + 2).copied().unwrap_or("stage").to_string()
                } else {
                    format!("stage_{}", stages.len())
                };

                let inherited_user = stage_users.get(&base_image).cloned().flatten();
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
                    stage_users.insert(cur.name.clone(), cur.user.clone());
                }
            }
            "ARG" | "ENV" => {
                let joined = rest.join(" ");
                let upper = joined.to_ascii_uppercase();
                let is_secret_name = [
                    "PASSWORD",
                    "SECRET",
                    "API_KEY",
                    "APIKEY",
                    "TOKEN",
                    "PRIVATE_KEY",
                    "AWS_SECRET",
                ]
                .iter()
                .any(|kw| upper.contains(kw))
                    && !line.contains("--mount=type=secret");

                let stage_label = stages
                    .last()
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "0".into());
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                attrs.insert(
                    "exposes_secret_in_metadata".into(),
                    is_secret_name.to_string(),
                );
                attrs.insert("stage".into(), stage_label.clone());
                instr_ordinal += 1;
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: format!("{instr}:{joined}"),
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
            "RUN" => {
                let lower = line.to_ascii_lowercase();
                let pipes_to_shell = (lower.contains("curl ") || lower.contains("wget "))
                    && (lower.contains("| sh")
                        || lower.contains("| bash")
                        || lower.contains("|sh")
                        || lower.contains("|bash"));
                let stage_label = stages
                    .last()
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "0".into());
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), "RUN".into());
                attrs.insert("pipes_download_to_shell".into(), pipes_to_shell.to_string());
                attrs.insert("stage".into(), stage_label.clone());
                instr_ordinal += 1;
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:RUN:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: format!("RUN:{instr_ordinal}"),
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
            _ => {}
        }
    }

    let stage_count = stages.len();
    for (idx, stage) in stages.iter().enumerate() {
        let is_final = idx + 1 == stage_count;
        let is_scratch_or_distroless_nonroot =
            stage.base_image == "scratch" || stage.base_image.contains(":nonroot");
        let runs_as_root = match stage.user.as_deref() {
            None => !is_scratch_or_distroless_nonroot,
            Some(u) => u == "root" || u == "0" || u.starts_with("0:"),
        };
        let mutable_latest =
            stage.base_image.ends_with(":latest") && !stage.base_image.contains("@sha256:");

        let mut attrs = DetMap::new();
        attrs.insert("base_image".into(), stage.base_image.clone());
        attrs.insert("is_final_stage".into(), is_final.to_string());
        attrs.insert("runs_as_root".into(), runs_as_root.to_string());
        attrs.insert(
            "final_runs_as_root".into(),
            (is_final && runs_as_root).to_string(),
        );
        attrs.insert("mutable_latest_tag".into(), mutable_latest.to_string());
        if let Some(ref u) = stage.user {
            attrs.insert("user".into(), u.clone());
        }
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

    unit
}
