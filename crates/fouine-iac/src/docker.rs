#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceEdge, ResourceNode, SourceSpan,
    SpanTable, UnitFacts,
};

#[derive(Clone, Debug)]
struct DockerStage {
    name: String,
    base_image: String,
    from_span: SourceSpan,
    user: Option<String>,
    user_known: bool,
    inherited_from: Option<String>,
    args: DetMap<String, String>,
}

fn expand_docker_args(input: &str, scope: &DetMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'{')
                && let Some(rel_end) = input[i + 2..].find('}')
            {
                let expr = &input[i + 2..i + 2 + rel_end];
                let (var, default) = expr
                    .split_once(":-")
                    .or_else(|| expr.split_once('-'))
                    .map_or((expr, None), |(v, d)| (v, Some(d)));
                if let Some(val) = scope.get(var) {
                    if val.is_empty()
                        && expr.contains(":-")
                        && let Some(d) = default
                    {
                        out.push_str(d);
                    } else {
                        out.push_str(val);
                    }
                } else if let Some(d) = default {
                    out.push_str(d);
                } else {
                    out.push_str(&input[i..i + 3 + rel_end]);
                }
                i += 3 + rel_end;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let var = &input[start..end];
                if let Some(val) = scope.get(var) {
                    out.push_str(val);
                } else {
                    out.push_str(&input[i..end]);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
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
    let empty_args = DetMap::new();
    analyze_dockerfile_for_target(path, src, None, &empty_args, None, limits, known_rule_ids)
}

/// Target-aware Dockerfile / Containerfile analysis resolving global vs stage `ARG` scope,
/// `USER` inheritance vs unknown external bases, `COPY --from` edges, selected target stage,
/// and intermediate-stage instructions (`ADR-018`, `ADR-021`).
pub fn analyze_dockerfile_for_target(
    path: &RepoPath,
    src: &str,
    target_stage: Option<&str>,
    build_args: &DetMap<String, String>,
    platform: Option<&str>,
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

    let mut global_args: DetMap<String, String> = DetMap::new();
    let mut stages: Vec<DockerStage> = Vec::new();
    let mut aliases: DetMap<String, usize> = DetMap::new();
    let mut offset = 0usize;
    let mut instr_ordinal = 0usize;
    let mut truncated = false;
    let mut instr_stage_idx: Vec<(usize, usize)> = Vec::new();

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
                let raw_base = rest.get(idx).copied().unwrap_or("");
                let mut from_scope = global_args.clone();
                for (k, v) in build_args {
                    from_scope.insert(k.clone(), v.clone());
                }
                let base_image = expand_docker_args(raw_base, &from_scope);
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
                let parent_idx = if is_self_alias {
                    None
                } else {
                    aliases.get(&base_lower).copied()
                };
                let (inherited_user, inherited_user_known, inherited_from) = match parent_idx {
                    Some(index) => (
                        stages[index].user.clone(),
                        stages[index].user_known,
                        Some(stages[index].name.clone()),
                    ),
                    None => (None, false, None),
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
                    user_known: inherited_user_known,
                    inherited_from,
                    args: DetMap::new(),
                });
            }
            "ARG" => {
                let raw = rest.join(" ");
                if let Some((k, v)) = raw.split_once('=') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').to_string();
                    let effective = build_args.get(key).cloned().unwrap_or(val);
                    if let Some(cur) = stages.last_mut() {
                        cur.args.insert(key.to_string(), effective);
                    } else {
                        global_args.insert(key.to_string(), effective);
                    }
                } else if let Some(key) = rest.first() {
                    let key = key.trim();
                    if let Some(cur) = stages.last_mut() {
                        let effective = build_args
                            .get(key)
                            .cloned()
                            .or_else(|| global_args.get(key).cloned())
                            .unwrap_or_default();
                        cur.args.insert(key.to_string(), effective);
                    } else {
                        let effective = build_args.get(key).cloned().unwrap_or_default();
                        global_args.insert(key.to_string(), effective);
                    }
                }
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                let (stage_label, stage_idx_opt) = if let Some(cur) = stages.last() {
                    (cur.name.clone(), Some(stages.len() - 1))
                } else {
                    ("0".into(), None)
                };
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                attrs.insert("args".into(), raw);
                attrs.insert("stage".into(), stage_label.clone());
                instr_ordinal += 1;
                let res_idx = unit.resources.len();
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: format!("{instr}:{instr_ordinal}"),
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
                if let Some(si) = stage_idx_opt {
                    instr_stage_idx.push((res_idx, si));
                }
            }
            "USER" => {
                if let Some(u) = rest.first()
                    && let Some(cur) = stages.last_mut()
                {
                    let expanded = expand_docker_args(u, &cur.args);
                    let known = !expanded.contains('$');
                    cur.user = Some(expanded);
                    cur.user_known = known;
                }
            }
            _ => {
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                let raw_joined = rest.join(" ");
                let (stage_label, joined, stage_idx_opt) = if let Some(cur) = stages.last() {
                    let expanded = if matches!(instr.as_str(), "COPY" | "ADD") {
                        expand_docker_args(&raw_joined, &cur.args)
                    } else {
                        raw_joined
                    };
                    (cur.name.clone(), expanded, Some(stages.len() - 1))
                } else {
                    ("0".into(), raw_joined, None)
                };
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                attrs.insert("args".into(), joined.clone());
                attrs.insert("stage".into(), stage_label.clone());
                let mut edges = Vec::new();
                if instr == "COPY"
                    && let Some(from_src) = rest.iter().find_map(|tok| tok.strip_prefix("--from="))
                {
                    let expanded_from = stages
                        .last()
                        .map(|s| expand_docker_args(from_src, &s.args))
                        .unwrap_or_else(|| from_src.to_string());
                    attrs.insert("copy_from".into(), expanded_from.clone());
                    let target_kind = if aliases.contains_key(&expanded_from.to_ascii_lowercase()) {
                        "DockerStage"
                    } else {
                        "ContainerImage"
                    };
                    edges.push(ResourceEdge {
                        target_kind: target_kind.into(),
                        target_name: expanded_from,
                        target_namespace: None,
                        relation: "copies_from".into(),
                    });
                }
                instr_ordinal += 1;
                // Rule messages interpolate {name}. Never include instruction
                // arguments here, even for custom rules and non-secret checks.
                let node_name = format!("{instr}:{instr_ordinal}");
                let res_idx = unit.resources.len();
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: node_name,
                    namespace: None,
                    deployment_unit: Some(path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges,
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: None,
                        helper_chain: Vec::new(),
                    }),
                });
                if let Some(si) = stage_idx_opt {
                    instr_stage_idx.push((res_idx, si));
                }
            }
        }
    }

    let stage_count = stages.len();
    let selected_idx = target_stage
        .and_then(|t| aliases.get(&t.to_ascii_lowercase()).copied())
        .or_else(|| stage_count.checked_sub(1));

    for (res_idx, si) in instr_stage_idx {
        let is_intermediate = selected_idx.is_some_and(|sel| si != sel);
        unit.resources[res_idx]
            .attributes
            .insert("is_intermediate_stage".into(), is_intermediate.to_string());
    }

    for (idx, stage) in stages.iter().enumerate() {
        if unit.resources.len() >= limits.max_graph_nodes {
            truncated = true;
            break;
        }
        let is_final = idx + 1 == stage_count;
        let is_selected = selected_idx == Some(idx);
        let mut attrs = DetMap::new();
        attrs.insert("base_image".into(), stage.base_image.clone());
        attrs.insert("is_final_stage".into(), is_final.to_string());
        attrs.insert("is_selected_stage".into(), is_selected.to_string());
        attrs.insert("user".into(), stage.user.clone().unwrap_or_default());
        attrs.insert("user_known".into(), stage.user_known.to_string());
        if let Some(plat) = platform {
            attrs.insert("platform".into(), plat.to_string());
        }
        let mut edges = Vec::new();
        if let Some(ref parent) = stage.inherited_from {
            edges.push(ResourceEdge {
                target_kind: "DockerStage".into(),
                target_name: parent.clone(),
                target_namespace: None,
                relation: "inherits_from".into(),
            });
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
            edges,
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

fn empty_docker_unit(path: &RepoPath, src: &str, lang: LanguageId) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: lang,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    }
}

fn local_dockerfile(base_dir: &str, context: &str, file: &str) -> Option<String> {
    for value in [context, file] {
        if value.is_empty() || value.starts_with('/') || value.contains([':', '$', '\\']) {
            return None;
        }
    }
    let clean = format!("{context}/{file}");
    let joined = if base_dir.is_empty() || base_dir == "." {
        clean
    } else {
        format!("{base_dir}/{clean}")
    };
    let mut parts = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn strip_hcl_comment_preserving_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if b == b'#' && !in_quotes {
            return &line[..i];
        }
        if b == b'/' && !in_quotes && bytes.get(i + 1) == Some(&b'/') {
            return &line[..i];
        }
    }
    line
}

fn parse_hcl_string_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Offline extractor for Docker Buildx Bake files (`docker-bake.json` / `docker-bake.hcl`).
/// Connects targets to local Dockerfiles, contexts, target stages, platforms, matrices, and
/// flags tag collisions without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_docker_bake(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let base_dir = path.parent().unwrap_or("");
    let variant_limit = limits.max_iac_variants;

    #[derive(Default)]
    struct BakeTarget {
        name: String,
        context: String,
        dockerfile: String,
        target: Option<String>,
        platforms: Vec<String>,
        tags: Vec<String>,
        contexts: Vec<(String, String)>,
        unresolved_matrix: bool,
        matrix_dims: Vec<usize>,
    }

    let mut targets: Vec<BakeTarget> = Vec::new();
    if path.file_name().ends_with(".json") {
        let Ok(doc) = serde_json::from_str::<Value>(src) else {
            unit.boundary_notices.push((
                DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
                "Cannot parse Docker Bake JSON document".into(),
            ));
            return unit;
        };
        if let Some(tmap) = doc.get("target").and_then(Value::as_object) {
            for (tname, spec) in tmap {
                let mut bt = BakeTarget {
                    name: tname.clone(),
                    context: spec
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or(".")
                        .to_string(),
                    dockerfile: spec
                        .get("dockerfile")
                        .and_then(Value::as_str)
                        .unwrap_or("Dockerfile")
                        .to_string(),
                    target: spec.get("target").and_then(Value::as_str).map(String::from),
                    ..Default::default()
                };
                if let Some(arr) = spec.get("platforms").and_then(Value::as_array) {
                    bt.platforms = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect();
                }
                if let Some(arr) = spec.get("tags").and_then(Value::as_array) {
                    bt.tags = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect();
                }
                if let Some(ctxs) = spec.get("contexts").and_then(Value::as_object) {
                    for (k, v) in ctxs {
                        if let Some(vs) = v.as_str() {
                            bt.contexts.push((k.clone(), vs.to_string()));
                        }
                    }
                }
                if let Some(mobj) = spec.get("matrix").and_then(Value::as_object) {
                    for values in mobj.values() {
                        match values.as_array() {
                            Some(items) if !items.is_empty() => bt.matrix_dims.push(items.len()),
                            _ => bt.unresolved_matrix = true,
                        }
                    }
                }
                targets.push(bt);
            }
        }
    } else {
        // Lightweight HCL target block parser.
        let mut cur: Option<BakeTarget> = None;
        let mut depth: usize = 0;
        let mut in_matrix = false;
        let mut in_contexts = false;
        for line in src.lines() {
            let trimmed = strip_hcl_comment_preserving_quotes(line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if cur.is_none()
                && let Some(rest) = trimmed.strip_prefix("target ")
                && let Some(q1) = rest.find('"')
                && let Some(q2) = rest[q1 + 1..].find('"')
            {
                let tname = rest[q1 + 1..q1 + 1 + q2].to_string();
                cur = Some(BakeTarget {
                    name: tname,
                    context: ".".into(),
                    dockerfile: "Dockerfile".into(),
                    ..Default::default()
                });
                depth = trimmed
                    .matches('{')
                    .count()
                    .saturating_sub(trimmed.matches('}').count());
                if depth == 0 {
                    unit.boundary_notices.push((
                        "fouine.boundary.unsupported_bake_target".into(),
                        "Malformed or inline Bake target".into(),
                    ));
                    cur = None;
                }
                continue;
            }
            if let Some(ref mut bt) = cur {
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if depth == 1 && matches!(key, "matrix" | "contexts") {
                        in_matrix = key == "matrix";
                        in_contexts = !in_matrix;
                        if let Some(body) = val.strip_prefix('{').and_then(|v| v.strip_suffix('}'))
                        {
                            for entry in body.split(',').filter(|_| in_contexts) {
                                if let Some((alias, target)) = entry.split_once('=') {
                                    bt.contexts.push((
                                        alias.trim().trim_matches('"').into(),
                                        target.trim().trim_matches('"').into(),
                                    ));
                                }
                            }
                            if in_matrix && !body.trim().is_empty() {
                                bt.unresolved_matrix = true;
                            }
                        }
                    } else if in_matrix {
                        let list = parse_hcl_string_list(val);
                        if !list.is_empty() {
                            bt.matrix_dims.push(list.len());
                        }
                    } else if in_contexts {
                        bt.contexts
                            .push((key.to_string(), val.trim_matches('"').to_string()));
                    } else if depth == 1 {
                        match key {
                            "context" => bt.context = val.trim_matches('"').to_string(),
                            "dockerfile" => bt.dockerfile = val.trim_matches('"').to_string(),
                            "target" => bt.target = Some(val.trim_matches('"').to_string()),
                            "platforms" => bt.platforms = parse_hcl_string_list(val),
                            "tags" => bt.tags = parse_hcl_string_list(val),
                            _ => {}
                        }
                    }
                }
                depth = depth
                    .saturating_add(trimmed.matches('{').count())
                    .saturating_sub(trimmed.matches('}').count());
                if depth <= 1 {
                    in_matrix = false;
                    in_contexts = false;
                }
                if depth == 0 {
                    targets.push(cur.take().unwrap());
                }
            }
        }
        if cur.is_some() {
            unit.boundary_notices.push((
                "fouine.boundary.unsupported_bake_target".into(),
                "Unterminated Bake target".into(),
            ));
        }
    }

    // Track tag ownership to detect collisions across Bake targets.
    // Keep borrowed tag keys and a target index. Repeating a large target
    // name per tag can turn a small input into a quadratic allocation.
    let mut tag_owners: DetMap<&str, Option<usize>> = DetMap::new();
    let mut expanded_variants = 0usize;
    let mut admitted = Vec::new();

    for bt in &targets {
        let matrix_count: usize = bt
            .matrix_dims
            .iter()
            .fold(1usize, |acc, count| acc.saturating_mul(*count));
        if bt.unresolved_matrix {
            unit.boundary_notices.push((
                "fouine.boundary.unsupported_bake_target".into(),
                "Unsupported Bake matrix dimension".into(),
            ));
            continue;
        }
        if matrix_count > variant_limit - expanded_variants {
            unit.boundary_notices.push((
                DiagnosticCode::IacVariantLimit.as_str().into(),
                format!(
                    "Docker Bake matrix variant count exceeded max_iac_variants ({variant_limit})"
                ),
            ));
            break;
        }
        expanded_variants += matrix_count;
        let owner = Some(admitted.len());
        admitted.push(bt);
        for tag in &bt.tags {
            let previous = tag_owners.entry(tag).or_insert(owner);
            if *previous != owner {
                *previous = None;
            }
        }
    }

    for bt in admitted {
        let mut attrs = DetMap::new();
        attrs.insert("context".into(), bt.context.clone());
        attrs.insert("dockerfile".into(), bt.dockerfile.clone());
        if let Some(ref t) = bt.target {
            attrs.insert("target".into(), t.clone());
        }
        if !bt.platforms.is_empty() {
            attrs.insert("platforms".into(), bt.platforms.join(","));
        }
        if !bt.tags.is_empty() {
            attrs.insert("tags".into(), bt.tags.join(","));
        }
        let collision = bt
            .tags
            .iter()
            .any(|tag| tag_owners.get(tag.as_str()).is_some_and(Option::is_none));
        attrs.insert("tag_collision".into(), collision.to_string());

        let mut edges = Vec::new();
        let local = local_dockerfile(base_dir, &bt.context, &bt.dockerfile);
        let found = local.as_ref().is_some_and(|df| {
            RepoPath::new(df).is_ok_and(|path| workspace_files.contains_key(&path))
        });
        attrs.insert("local_dockerfile_found".into(), found.to_string());
        if let Some(df_rel) = local {
            edges.push(ResourceEdge {
                target_kind: "Dockerfile".into(),
                target_name: df_rel,
                target_namespace: bt.target.clone(),
                relation: "builds_dockerfile".into(),
            });
        } else {
            unit.boundary_notices.push((
                "fouine.boundary.unresolved_build_context".into(),
                "Bake context cannot be resolved locally".into(),
            ));
        }
        for (cname, ctarget) in &bt.contexts {
            edges.push(ResourceEdge {
                target_kind: if ctarget.starts_with("target:") {
                    "DockerBakeTarget".into()
                } else {
                    "BuildContext".into()
                },
                target_name: ctarget
                    .strip_prefix("target:")
                    .unwrap_or(ctarget)
                    .to_string(),
                target_namespace: Some(cname.clone()),
                relation: "uses_context".into(),
            });
        }
        unit.resources.push(ResourceNode {
            id: format!("bake:target:{}", bt.name),
            kind: "DockerBakeTarget".into(),
            name: bt.name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges,
            origin: None,
        });
    }
    unit
}

/// Offline extractor for Docker Compose files connecting `services.<name>.build` to local
/// Dockerfiles and target stages without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_compose(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    _limits: FuelLimits,
) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let base_dir = path.parent().unwrap_or("");
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        unit.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
            "Cannot parse Compose YAML document".into(),
        ));
        return unit;
    };
    let Some(services) = doc.get("services").and_then(Value::as_object) else {
        return unit;
    };
    for (svc_name, svc) in services {
        let mut attrs = DetMap::new();
        let mut edges = Vec::new();
        if let Some(img) = svc.get("image").and_then(Value::as_str) {
            attrs.insert("image".into(), img.to_string());
        }
        if let Some(build) = svc.get("build") {
            let (ctx, df, target) = if let Some(s) = build.as_str() {
                (s.to_string(), "Dockerfile".to_string(), None)
            } else if let Some(obj) = build.as_object() {
                let ctx = obj
                    .get("context")
                    .and_then(Value::as_str)
                    .unwrap_or(".")
                    .to_string();
                let df = obj
                    .get("dockerfile")
                    .and_then(Value::as_str)
                    .unwrap_or("Dockerfile")
                    .to_string();
                let target = obj.get("target").and_then(Value::as_str).map(String::from);
                if let Some(plats) = obj.get("platforms").and_then(Value::as_array) {
                    let list: Vec<&str> = plats.iter().filter_map(Value::as_str).collect();
                    if !list.is_empty() {
                        attrs.insert("platforms".into(), list.join(","));
                    }
                }
                (ctx, df, target)
            } else {
                continue;
            };
            let Some(df_rel) = local_dockerfile(base_dir, &ctx, &df) else {
                unit.boundary_notices.push((
                    "fouine.boundary.unresolved_build_context".into(),
                    "Compose context cannot be resolved locally".into(),
                ));
                continue;
            };
            attrs.insert("context".into(), ctx);
            attrs.insert("dockerfile".into(), df_rel.clone());
            if let Some(ref t) = target {
                attrs.insert("target".into(), t.clone());
            }
            let local_df_present =
                RepoPath::new(&df_rel).is_ok_and(|path| workspace_files.contains_key(&path));
            attrs.insert(
                "local_dockerfile_found".into(),
                local_df_present.to_string(),
            );
            edges.push(ResourceEdge {
                target_kind: "Dockerfile".into(),
                target_name: df_rel,
                target_namespace: target,
                relation: "builds_dockerfile".into(),
            });
        }
        unit.resources.push(ResourceNode {
            id: format!("compose:service:{svc_name}"),
            kind: "ComposeService".into(),
            name: svc_name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges,
            origin: None,
        });
    }
    unit
}

/// Offline extractor for `apko` image configs capturing `accounts.run-as`, `archs`, and
/// `contents.packages` without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_apko(path: &RepoPath, src: &str, _limits: FuelLimits) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        unit.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
            "Cannot parse apko YAML document".into(),
        ));
        return unit;
    };
    let mut attrs = DetMap::new();
    let run_as = doc
        .get("accounts")
        .and_then(|a| a.get("run-as"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(String::from))
        });
    if let Some(ra) = run_as {
        attrs.insert("run_as".into(), ra);
        attrs.insert("user_known".into(), "true".into());
    } else {
        attrs.insert("user_known".into(), "false".into());
    }
    if let Some(archs) = doc.get("archs").and_then(Value::as_array) {
        let list: Vec<&str> = archs.iter().filter_map(Value::as_str).collect();
        if !list.is_empty() {
            attrs.insert("platforms".into(), list.join(","));
        }
    }
    if let Some(pkgs) = doc
        .get("contents")
        .and_then(|c| c.get("packages"))
        .and_then(Value::as_array)
    {
        let list: Vec<&str> = pkgs.iter().filter_map(Value::as_str).collect();
        attrs.insert("package_count".into(), list.len().to_string());
    }
    unit.resources.push(ResourceNode {
        id: format!("apko:{}", path.as_str()),
        kind: "ApkoConfig".into(),
        name: path.file_name().to_string(),
        namespace: None,
        deployment_unit: Some(path.as_str().to_string()),
        attributes: attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: Vec::new(),
        origin: None,
    });
    unit
}
