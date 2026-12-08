#![forbid(unsafe_code)]

use fouine_core::{
    ContentDigest, DetMap, DetSet, FileId, RepoPath, SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{
    AstFindingCandidate, FileSpan, ImportScope, LanguageId, OriginSpan, ResourceNode, SourceSpan,
    SpanTable, UnitFacts,
};

#[derive(Clone, Debug)]
struct DockerStage {
    name: String,
    base_image: String,
    from_span: SourceSpan,
    user: Option<String>,
}

/// Multi-stage Dockerfile / Containerfile DAG analyzer (`ADR-008 §4`):
/// - `FD001`: Final runtime stage runs as root (no non-root `USER`)
/// - `FD002`: Mutable `:latest` base image without `@sha256:` digest
/// - `FD003`: Sensitive secret/token in `ARG` or `ENV`
/// - `FD004`: Unverified `curl | sh` / `wget | bash` download-and-execute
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
                // Skip optional `--platform=...` flag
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

                // Inherit `USER` when `FROM <earlier-stage>` references a previous stage.
                let inherited_user = stage_users.get(&base_image).cloned().flatten();

                // FD002: mutable `:latest` image tag without `@sha256:`
                if base_image.ends_with(":latest") && !base_image.contains("@sha256:") {
                    unit.ast_findings.push(AstFindingCandidate {
                        rule_id: "FD002".into(),
                        message: format!(
                            "Dockerfile FROM uses mutable `:latest` tag `{base_image}` without immutable digest (CWE-829)."
                        ),
                        callable_qname: format!("stage:{stage_name}"),
                        span,
                        normalized_match: format!("docker:latest:{base_image}"),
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

                stages.push(DockerStage {
                    name: stage_name.clone(),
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
                .any(|kw| upper.contains(kw));
                if is_secret_name && !line.contains("--mount=type=secret") {
                    unit.ast_findings.push(AstFindingCandidate {
                        rule_id: "FD003".into(),
                        message: format!(
                            "Dockerfile {instr} exposes secret-like variable in image metadata history (CWE-798)."
                        ),
                        callable_qname: stages
                            .last()
                            .map(|s| format!("stage:{}", s.name))
                            .unwrap_or_else(|| "stage:0".into()),
                        span,
                        normalized_match: format!("docker:secret:{instr}:{joined}"),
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
            "RUN" => {
                let lower = line.to_ascii_lowercase();
                if (lower.contains("curl ") || lower.contains("wget "))
                    && (lower.contains("| sh")
                        || lower.contains("| bash")
                        || lower.contains("|sh")
                        || lower.contains("|bash"))
                {
                    unit.ast_findings.push(AstFindingCandidate {
                        rule_id: "FD004".into(),
                        message: "Dockerfile RUN pipes remote download directly into shell without integrity verification (CWE-829).".into(),
                        callable_qname: stages
                            .last()
                            .map(|s| format!("stage:{}", s.name))
                            .unwrap_or_else(|| "stage:0".into()),
                        span,
                        normalized_match: "docker:curl-pipe-sh".into(),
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
            _ => {}
        }
    }

    // Record stages as ResourceNodes and check FD001 on the final runtime stage!
    for stage in &stages {
        let mut attrs = DetMap::new();
        attrs.insert("base_image".into(), stage.base_image.clone());
        if let Some(ref u) = stage.user {
            attrs.insert("user".into(), u.clone());
        }
        unit.resources.push(ResourceNode {
            id: format!("docker_stage/{}", stage.name),
            kind: "DockerStage".into(),
            name: stage.name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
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

    if let Some(final_stage) = stages.last() {
        let is_scratch_or_distroless_nonroot =
            final_stage.base_image == "scratch" || final_stage.base_image.contains(":nonroot");
        let runs_as_root = match final_stage.user.as_deref() {
            None => !is_scratch_or_distroless_nonroot,
            Some(u) => u == "root" || u == "0" || u.starts_with("0:"),
        };
        if runs_as_root {
            unit.ast_findings.push(AstFindingCandidate {
                rule_id: "FD001".into(),
                message: format!(
                    "Final runtime stage `{}` (FROM `{}`) runs as root without dropping privileges via USER (CWE-250).",
                    final_stage.name, final_stage.base_image
                ),
                callable_qname: format!("stage:{}", final_stage.name),
                span: final_stage.from_span,
                normalized_match: format!("docker:final-root:{}", final_stage.name),
                origin: Some(OriginSpan {
                    template_span: FileSpan {
                        path: path.clone(),
                        span: final_stage.from_span,
                    },
                    value_origin: None,
                    helper_chain: Vec::new(),
                }),
            });
        }
    }

    unit
}
