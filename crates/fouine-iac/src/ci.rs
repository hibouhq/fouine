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

fn empty_ci_unit(path: &RepoPath, src: &str, known_rule_ids: Option<&DetSet<String>>) -> UnitFacts {
    let sup = extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Kubernetes,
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
    }
}

fn has_untrusted_gha_expr(run_script: &str) -> bool {
    let mut rest = run_script;
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let expr = &after[..end];
        if expr.contains("github.event.") || expr.contains("github.head_ref") {
            return true;
        }
        rest = &after[end + 2..];
    }
    false
}

fn origin_for_needle(path: &RepoPath, src: &str, needle: &str) -> OriginSpan {
    let start = src.find(needle).unwrap_or(0) as u32;
    let end = start + needle.len() as u32;
    OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span: SourceSpan::new(start, end),
        },
        value_origin: None,
        helper_chain: Vec::new(),
    }
}

pub fn is_github_actions_path(path: &RepoPath) -> bool {
    let s = path.as_str();
    let in_workflows = s.starts_with(".github/workflows/") || s.contains("/.github/workflows/");
    in_workflows
        && path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
}

pub fn is_gitlab_ci_path(path: &RepoPath) -> bool {
    matches!(path.file_name(), ".gitlab-ci.yml" | ".gitlab-ci.yaml")
}

fn parse_triggers(on_val: Option<&Value>) -> (Vec<String>, bool) {
    let mut triggers = Vec::new();
    match on_val {
        Some(Value::String(s)) => triggers.push(s.clone()),
        Some(Value::Array(arr)) => {
            for v in arr {
                if let Some(s) = v.as_str() {
                    triggers.push(s.to_string());
                }
            }
        }
        Some(Value::Object(map)) => {
            for k in map.keys() {
                triggers.push(k.clone());
            }
        }
        _ => {}
    }
    let untrusted = triggers
        .iter()
        .any(|t| t == "pull_request_target" || t == "workflow_run");
    (triggers, untrusted)
}

fn evaluate_permissions(val: Option<&Value>) -> (bool, bool) {
    match val {
        None => (false, false),
        Some(Value::String(s)) => (true, s == "write-all"),
        Some(Value::Object(map)) => {
            let broad_write = map.iter().any(|(k, v)| {
                matches!(k.as_str(), "contents" | "id-token" | "packages" | "actions")
                    && v.as_str() == Some("write")
            });
            (true, broad_write)
        }
        Some(_) => (true, false),
    }
}

fn resolve_repo_root_local(raw: &str) -> Option<RepoPath> {
    let cleaned = raw.trim().trim_start_matches("./").trim_start_matches('/');
    if cleaned.contains("..") {
        return None;
    }
    RepoPath::new(cleaned).ok()
}

/// Analyzes a GitHub Actions workflow YAML offline, modeling trigger trust,
/// permissions, reusable job `uses:` edges/boundaries, expression injection
/// in `run:`, deprecated workflow commands, and cache usage (`ADR-018`, `ADR-021`).
pub fn analyze_github_actions(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_github_actions_with_rules(path, src, workspace_files, limits, None)
}

pub fn analyze_github_actions_with_rules(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let mut facts = empty_ci_unit(path, src, known_rule_ids);
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().to_string(),
            "Cannot parse GitHub Actions workflow YAML".to_string(),
        ));
        return facts;
    };

    // Note: YAML 1.1 parsers may parse `on:` as boolean key `"true"`.
    let on_val = doc.get("on").or_else(|| doc.get("true"));
    let (triggers, untrusted_trigger) = parse_triggers(on_val);
    let (wf_perm_explicit, wf_write_all) = evaluate_permissions(doc.get("permissions"));

    let mut wf_attrs = DetMap::new();
    wf_attrs.insert("source_kind".to_string(), "github_actions".to_string());
    if !triggers.is_empty() {
        wf_attrs.insert("triggers".to_string(), triggers.join(","));
    }
    wf_attrs.insert(
        "untrusted_trigger".to_string(),
        untrusted_trigger.to_string(),
    );
    wf_attrs.insert(
        "permissions_explicit".to_string(),
        wf_perm_explicit.to_string(),
    );
    wf_attrs.insert(
        "write_all_permissions".to_string(),
        wf_write_all.to_string(),
    );

    let mut wf_edges = Vec::new();
    if let Some(jobs) = doc.get("jobs").and_then(Value::as_object) {
        for (job_id, job_val) in jobs {
            if facts.resources.len() >= limits.max_graph_nodes {
                facts.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!(
                        "GitHub Actions job limit exceeded ({})",
                        limits.max_graph_nodes
                    ),
                ));
                break;
            }
            let (job_perm_explicit, job_write_all) =
                evaluate_permissions(job_val.get("permissions"));
            let mut job_attrs = DetMap::new();
            job_attrs.insert("source_kind".to_string(), "github_actions".to_string());
            job_attrs.insert(
                "untrusted_trigger".to_string(),
                untrusted_trigger.to_string(),
            );
            job_attrs.insert(
                "permissions_explicit".to_string(),
                (job_perm_explicit || wf_perm_explicit).to_string(),
            );
            job_attrs.insert(
                "write_all_permissions".to_string(),
                (job_write_all || (!job_perm_explicit && wf_write_all)).to_string(),
            );

            let mut job_edges = Vec::new();
            if let Some(uses) = job_val.get("uses").and_then(Value::as_str) {
                if uses.starts_with("./") {
                    if let Some(target_path) = resolve_repo_root_local(uses)
                        && target_path != *path
                        && workspace_files.contains_key(&target_path)
                    {
                        let edge = ResourceEdge {
                            target_kind: "GitHubWorkflow".to_string(),
                            target_name: target_path.as_str().to_string(),
                            target_namespace: None,
                            relation: "calls_workflow".to_string(),
                        };
                        wf_edges.push(edge.clone());
                        job_edges.push(edge);
                    } else if uses.trim_start_matches("./") == path.as_str() {
                        facts.boundary_notices.push((
                            DiagnosticCode::TerraformModuleCycle.as_str().to_string(),
                            format!("Self-recursive reusable workflow ignored: {uses}"),
                        ));
                    } else {
                        facts.boundary_notices.push((
                            DiagnosticCode::ExternalModuleUnresolved
                                .as_str()
                                .to_string(),
                            format!("Local reusable workflow not found: {uses}"),
                        ));
                    }
                } else {
                    job_attrs.insert("remote_reusable_workflow".to_string(), uses.to_string());
                    facts.boundary_notices.push((
                        DiagnosticCode::ExternalModuleUnresolved
                            .as_str()
                            .to_string(),
                        format!("Remote reusable workflow unresolved offline: {uses}"),
                    ));
                }
            }

            let mut untrusted_expr_in_run = false;
            let mut deprecated_syntax = false;
            let mut uses_cache = false;
            if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
                for step in steps {
                    if let Some(uses) = step.get("uses").and_then(Value::as_str)
                        && uses.contains("actions/cache")
                    {
                        uses_cache = true;
                    }
                    if let Some(with_obj) = step.get("with").and_then(Value::as_object)
                        && with_obj.contains_key("cache")
                    {
                        uses_cache = true;
                    }
                    if let Some(run_script) = step.get("run").and_then(Value::as_str) {
                        if has_untrusted_gha_expr(run_script) {
                            untrusted_expr_in_run = true;
                        }
                        if run_script.contains("::set-output")
                            || run_script.contains("::save-state")
                        {
                            deprecated_syntax = true;
                        }
                    }
                }
            }
            job_attrs.insert(
                "untrusted_expr_in_run".to_string(),
                untrusted_expr_in_run.to_string(),
            );
            job_attrs.insert(
                "deprecated_syntax".to_string(),
                deprecated_syntax.to_string(),
            );
            job_attrs.insert("uses_cache".to_string(), uses_cache.to_string());

            facts.resources.push(ResourceNode {
                id: format!("gha-job:{}:{job_id}", path.as_str()),
                kind: "GitHubWorkflowJob".to_string(),
                name: job_id.clone(),
                namespace: None,
                deployment_unit: Some(".github/workflows".to_string()),
                attributes: job_attrs,
                attribute_origins: DetMap::new(),
                labels: DetMap::new(),
                edges: job_edges,
                origin: Some(origin_for_needle(path, src, job_id)),
            });
        }
    }

    facts.resources.push(ResourceNode {
        id: format!("gha-wf:{}", path.as_str()),
        kind: "GitHubWorkflow".to_string(),
        name: path.file_name().to_string(),
        namespace: None,
        deployment_unit: Some(".github/workflows".to_string()),
        attributes: wf_attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: wf_edges,
        origin: Some(origin_for_needle(path, src, path.file_name())),
    });

    facts
}

fn collect_gitlab_jobs(
    cur_path: &RepoPath,
    cur_src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    visited: &mut DetSet<RepoPath>,
    limits: FuelLimits,
    facts: &mut UnitFacts,
) {
    if !visited.insert(cur_path.clone()) {
        facts.boundary_notices.push((
            DiagnosticCode::TerraformModuleCycle.as_str().to_string(),
            format!("Cyclic GitLab CI include detected at {}", cur_path.as_str()),
        ));
        return;
    }

    let Ok(doc) = serde_saphyr::from_str::<Value>(cur_src) else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().to_string(),
            format!("Cannot parse GitLab CI YAML: {}", cur_path.as_str()),
        ));
        return;
    };

    let mut include_edges = Vec::new();
    if let Some(inc) = doc.get("include") {
        let items: Vec<&Value> = match inc {
            Value::Array(arr) => arr.iter().collect(),
            other => vec![other],
        };
        for item in items {
            match item {
                Value::String(s) => {
                    if let Some(target) = resolve_repo_root_local(s)
                        && let Some(target_src) = workspace_files.get(&target)
                    {
                        include_edges.push(ResourceEdge {
                            target_kind: "GitLabCiFile".to_string(),
                            target_name: target.as_str().to_string(),
                            target_namespace: None,
                            relation: "includes_ci".to_string(),
                        });
                        collect_gitlab_jobs(
                            &target,
                            target_src,
                            workspace_files,
                            visited,
                            limits,
                            facts,
                        );
                    } else {
                        facts.boundary_notices.push((
                            DiagnosticCode::ExternalModuleUnresolved
                                .as_str()
                                .to_string(),
                            format!("GitLab CI include unresolved: {s}"),
                        ));
                    }
                }
                Value::Object(map) => {
                    if let Some(local) = map.get("local").and_then(Value::as_str) {
                        if let Some(target) = resolve_repo_root_local(local)
                            && let Some(target_src) = workspace_files.get(&target)
                        {
                            include_edges.push(ResourceEdge {
                                target_kind: "GitLabCiFile".to_string(),
                                target_name: target.as_str().to_string(),
                                target_namespace: None,
                                relation: "includes_ci".to_string(),
                            });
                            collect_gitlab_jobs(
                                &target,
                                target_src,
                                workspace_files,
                                visited,
                                limits,
                                facts,
                            );
                        } else {
                            facts.boundary_notices.push((
                                DiagnosticCode::ExternalModuleUnresolved
                                    .as_str()
                                    .to_string(),
                                format!("GitLab CI local include not found: {local}"),
                            ));
                        }
                    } else {
                        for remote_key in ["remote", "project", "template"] {
                            if let Some(val) = map.get(remote_key).and_then(Value::as_str) {
                                facts.boundary_notices.push((
                                    DiagnosticCode::ExternalModuleUnresolved
                                        .as_str()
                                        .to_string(),
                                    format!(
                                        "GitLab CI {remote_key} include unresolved offline: {val}"
                                    ),
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut file_attrs = DetMap::new();
    file_attrs.insert("source_kind".to_string(), "gitlab_ci".to_string());
    let file_has_cache = doc.get("cache").is_some();
    file_attrs.insert("uses_cache".to_string(), file_has_cache.to_string());
    facts.resources.push(ResourceNode {
        id: format!("gitlab-file:{}", cur_path.as_str()),
        kind: "GitLabCiFile".to_string(),
        name: cur_path.as_str().to_string(),
        namespace: None,
        deployment_unit: Some("gitlab-ci".to_string()),
        attributes: file_attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: include_edges,
        origin: Some(origin_for_needle(cur_path, cur_src, cur_path.file_name())),
    });

    const RESERVED_KEYS: &[&str] = &[
        "stages",
        "variables",
        "include",
        "default",
        "workflow",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
    ];
    if let Some(map) = doc.as_object() {
        for (job_name, job_val) in map {
            if job_name.starts_with('.') || RESERVED_KEYS.contains(&job_name.as_str()) {
                continue;
            }
            let Some(job_obj) = job_val.as_object() else {
                continue;
            };
            if facts.resources.len() >= limits.max_graph_nodes {
                facts.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!("GitLab CI job limit exceeded ({})", limits.max_graph_nodes),
                ));
                break;
            }
            let deprecated = job_obj.contains_key("only") || job_obj.contains_key("except");
            let uses_cache = file_has_cache || job_obj.contains_key("cache");
            let mut attrs = DetMap::new();
            attrs.insert("source_kind".to_string(), "gitlab_ci".to_string());
            attrs.insert("deprecated_syntax".to_string(), deprecated.to_string());
            attrs.insert("uses_cache".to_string(), uses_cache.to_string());
            if let Some(stage) = job_obj.get("stage").and_then(Value::as_str) {
                attrs.insert("stage".to_string(), stage.to_string());
            }
            facts.resources.push(ResourceNode {
                id: format!("gitlab-job:{}:{job_name}", cur_path.as_str()),
                kind: "GitLabCiJob".to_string(),
                name: job_name.clone(),
                namespace: None,
                deployment_unit: Some("gitlab-ci".to_string()),
                attributes: attrs,
                attribute_origins: DetMap::new(),
                labels: DetMap::new(),
                edges: Vec::new(),
                origin: Some(origin_for_needle(cur_path, cur_src, job_name)),
            });
        }
    }
}

/// Analyzes a GitLab CI configuration offline with cycle-guarded local `include:`
/// resolution and explicit boundary notices for remote/project/template includes.
pub fn analyze_gitlab_ci(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_gitlab_ci_with_rules(path, src, workspace_files, limits, None)
}

pub fn analyze_gitlab_ci_with_rules(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let mut facts = empty_ci_unit(path, src, known_rule_ids);
    let mut visited = DetSet::new();
    collect_gitlab_jobs(path, src, workspace_files, &mut visited, limits, &mut facts);
    facts
}
