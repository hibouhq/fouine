#![forbid(unsafe_code)]

use fouine_core::{ContentDigest, DetMap, DiagnosticCode, FuelLimits, RepoPath};
use fouine_ir::UnitFacts;

mod build_graph;
pub mod ci;
pub mod cloudformation;
pub mod docker;
pub mod helm;
pub mod k8s;
pub mod schema;
pub mod shell;
pub mod terraform;

pub use ci::{
    analyze_github_actions, analyze_gitlab_ci, is_github_actions_path, is_gitlab_ci_path,
};
pub use cloudformation::{
    analyze_arm_template, analyze_bicep, analyze_cloudformation, is_bicep_path,
    looks_like_arm_template, looks_like_cloudformation,
};
pub use docker::{
    analyze_apko, analyze_compose, analyze_docker_bake, analyze_dockerfile,
    analyze_dockerfile_for_target, analyze_dockerfile_with_limits,
};
pub use helm::{
    HelmChartInput, ProvenancedString, analyze_helm_release_with_overrides, apply_set_overrides,
    render_helm_chart,
};
pub use k8s::{analyze_k8s_documents, annotate_k8s_cross_resource_facts};
pub use schema::{
    CrdSchemaIndex, analyze_ansible, analyze_openapi_schema, detect_yaml_ambiguities,
    is_ansible_path, looks_like_openapi, validate_local_crds,
};
pub use shell::{ShellScriptFacts, analyze_shell_script};
pub use terraform::{
    analyze_terraform_plan_json, analyze_terraform_workspace, looks_like_terraform_plan_json,
    parse_tfvars,
};

/// Deterministic cache/evaluation key for an effective-state IaC invocation
/// (`ADR-018`, Hibou `ADR-070`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IacInvocationKey {
    pub workspace: String,
    pub target: String,
    pub platform: Option<String>,
    pub input_digests: DetMap<RepoPath, ContentDigest>,
    pub ordered_overrides: Vec<(String, String)>,
}

impl IacInvocationKey {
    pub fn digest(&self) -> ContentDigest {
        let mut buf = Vec::new();
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, &self.workspace);
        push_str(&mut buf, &self.target);
        push_str(&mut buf, self.platform.as_deref().unwrap_or(""));
        buf.extend_from_slice(&(self.input_digests.len() as u32).to_be_bytes());
        for (path, dig) in &self.input_digests {
            push_str(&mut buf, path.as_str());
            buf.extend_from_slice(dig.as_bytes());
        }
        buf.extend_from_slice(&(self.ordered_overrides.len() as u32).to_be_bytes());
        for (k, v) in &self.ordered_overrides {
            push_str(&mut buf, k);
            push_str(&mut buf, v);
        }
        ContentDigest::hash("fouine.iac-invocation.v1", &[&buf])
    }

    /// Builds an invocation key by deterministically digesting every IaC input
    /// file in `files` (`ADR-018`, Hibou `ADR-070`), skipping unrelated `.json` files.
    pub fn from_workspace_files(
        workspace: impl Into<String>,
        files: &DetMap<RepoPath, String>,
        ordered_overrides: Vec<(String, String)>,
    ) -> Self {
        let has_kustomize = files
            .keys()
            .any(|p| matches!(p.file_name(), "kustomization.yaml" | "kustomization.yml"));
        let mut input_digests = DetMap::new();
        for (path, src) in files {
            if is_iac_workspace_entry(path, src, has_kustomize) {
                input_digests.insert(
                    path.clone(),
                    ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
                );
            }
        }
        Self {
            workspace: workspace.into(),
            target: String::new(),
            platform: None,
            input_digests,
            ordered_overrides,
        }
    }
}

/// Summarizes winning-value provenance for every IaC attribute that carries an
/// explicit `OriginSpan` (`ADR-008`, `ADR-018`, Hibou `ADR-070`).
pub fn summarize_winning_provenance(units: &[UnitFacts]) -> DetMap<String, String> {
    let mut out = DetMap::new();
    for unit in units {
        for res in &unit.resources {
            for (attr, origin) in &res.attribute_origins {
                let loc = origin
                    .value_origin
                    .as_deref()
                    .unwrap_or(&origin.template_span);
                let mut desc = format!(
                    "{}:{}..{}",
                    loc.path.as_str(),
                    loc.span.start_byte,
                    loc.span.end_byte
                );
                if !origin.helper_chain.is_empty() {
                    let chain: Vec<&str> = origin
                        .helper_chain
                        .iter()
                        .map(|h| h.path.as_str())
                        .collect();
                    desc.push_str(&format!(" via {}", chain.join(" -> ")));
                }
                out.insert(format!("{}.{attr}", res.id), desc);
            }
        }
    }
    out
}

pub const K8S_MANIFEST_EXTENSIONS: &[&str] = &["yaml", "yml"];
pub const HELM_INPUT_EXTENSIONS: &[&str] = &["yaml", "yml", "tpl"];
pub const KUSTOMIZE_INPUT_EXTENSIONS: &[&str] = &["yaml", "yml", "json"];
pub const TERRAFORM_EXTENSIONS: &[&str] = &["tf", "tfvars"];

pub fn is_k8s_manifest_path(path: &RepoPath) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
}

pub fn is_helm_input_path(path: &RepoPath) -> bool {
    is_k8s_manifest_path(path)
        || path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("tpl"))
}

pub fn is_kustomize_input_path(path: &RepoPath) -> bool {
    is_k8s_manifest_path(path)
        || path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

pub fn is_terraform_path(path: &RepoPath) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("tf") || e.eq_ignore_ascii_case("tfvars"))
}

pub fn is_dockerfile_path(path: &RepoPath) -> bool {
    let fname = path.file_name();
    fname == "Dockerfile"
        || fname.starts_with("Dockerfile.")
        || fname == "Containerfile"
        || fname.starts_with("Containerfile.")
        || path.extension().is_some_and(|e| {
            e.eq_ignore_ascii_case("dockerfile") || e.eq_ignore_ascii_case("containerfile")
        })
}

pub fn is_docker_bake_path(path: &RepoPath) -> bool {
    matches!(path.file_name(), "docker-bake.hcl" | "docker-bake.json")
        || path.file_name().ends_with(".bake.hcl")
        || path.file_name().ends_with(".bake.json")
}

pub fn is_compose_path(path: &RepoPath) -> bool {
    matches!(
        path.file_name(),
        "compose.yaml" | "compose.yml" | "docker-compose.yaml" | "docker-compose.yml"
    )
}

pub fn is_apko_path(path: &RepoPath) -> bool {
    let fname = path.file_name();
    fname == "apko.yaml"
        || fname == "apko.yml"
        || fname.ends_with(".apko.yaml")
        || fname.ends_with(".apko.yml")
}

/// Returns true for path-identifiable IaC / CI / build-config files without
/// treating arbitrary `.json` files (such as `package-lock.json`) as IaC.
pub fn is_iac_input_path(path: &RepoPath) -> bool {
    is_dockerfile_path(path)
        || is_docker_bake_path(path)
        || is_compose_path(path)
        || is_apko_path(path)
        || is_terraform_path(path)
        || is_bicep_path(path)
        || is_github_actions_path(path)
        || is_gitlab_ci_path(path)
        || is_ansible_path(path)
        || is_helm_input_path(path)
        || is_k8s_manifest_path(path)
}

/// Returns true when `(path, src)` participates in workspace IaC analysis,
/// including `.json` files only when they match a known IaC schema or live
/// alongside a Kustomization manifest.
pub fn is_iac_workspace_entry(path: &RepoPath, src: &str, has_kustomize: bool) -> bool {
    if is_iac_input_path(path) {
        return true;
    }
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return has_kustomize
            || terraform::looks_like_terraform_plan_json(src)
            || cloudformation::looks_like_arm_template(src)
            || cloudformation::looks_like_cloudformation(src)
            || schema::looks_like_openapi(src);
    }
    false
}

/// Runs all unified IaC analyzers (`Helm`, `Kubernetes`/`Kustomize`, `Terraform`/`OpenTofu`,
/// `Dockerfile`) over a workspace file map, returning `UnitFacts` containing `ResourceNode`s,
/// dual-location `OriginSpan` findings, and `fouine.boundary.*` notices (`ADR-008`).
pub fn analyze_iac_workspace(
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&fouine_core::DetSet<String>>,
) -> Vec<UnitFacts> {
    analyze_iac_workspace_with_snippets(files, limits, known_rule_ids).0
}

/// Runs all unified IaC analyzers and also returns extracted shell and polyglot
/// `EmbeddedSnippet`s keyed by host `RepoPath` (`ADR-022`).
pub fn analyze_iac_workspace_with_snippets(
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&fouine_core::DetSet<String>>,
) -> (
    Vec<UnitFacts>,
    DetMap<RepoPath, Vec<fouine_ir::EmbeddedSnippet>>,
) {
    let mut units: Vec<UnitFacts> = Vec::new();
    let mut snippets: DetMap<RepoPath, Vec<fouine_ir::EmbeddedSnippet>> = DetMap::new();

    // 1. Discover Helm chart roots (`Chart.yaml`).
    let mut helm_roots: Vec<String> = files
        .keys()
        .filter(|p| p.file_name() == "Chart.yaml")
        .map(|p| p.parent().unwrap_or("").to_string())
        .collect();
    helm_roots.sort();
    helm_roots.dedup();

    let mut handled_by_helm = fouine_core::DetSet::new();

    for root in &helm_roots {
        let mut chart_units = helm::analyze_helm_chart_root(
            root,
            files,
            limits,
            known_rule_ids,
            &mut handled_by_helm,
        );
        units.append(&mut chart_units);
    }
    let mut gitops_units = helm::analyze_gitops_helm_releases(files, limits, known_rule_ids);
    units.append(&mut gitops_units);

    // 2. Kustomize overlays (`kustomization.yaml` / `kustomization.yml`, `ADR-008 §2`).
    let mut kustomize_units =
        k8s::analyze_kustomize_overlays(files, &handled_by_helm, limits, known_rule_ids);
    let broken_kustomize_dirs: fouine_core::DetSet<String> = kustomize_units
        .iter()
        .filter(|u| {
            u.boundary_notices.iter().any(|(id, _)| {
                id == DiagnosticCode::InvalidKustomization.as_str()
                    || id == DiagnosticCode::IacVariantLimit.as_str()
                    || id == DiagnosticCode::ResourceBudgetExceeded.as_str()
            })
        })
        .map(|u| u.path.parent().unwrap_or("root").to_string())
        .collect();
    k8s::annotate_k8s_cross_resource_facts(&mut kustomize_units);
    units.append(&mut kustomize_units);

    // 3. Standalone specialized YAML/JSON/Bicep & Kubernetes manifests (not inside a Helm chart's templates/).
    let mut standalone_k8s_units = DetMap::<&str, Vec<UnitFacts>>::new();
    for (path, src) in files {
        if handled_by_helm.contains(path) {
            continue;
        }
        if is_github_actions_path(path) {
            let (u, snips) =
                ci::analyze_github_actions_with_snippets(path, src, files, limits, known_rule_ids);
            if !snips.is_empty() {
                snippets.entry(path.clone()).or_default().extend(snips);
            }
            units.push(u);
        } else if is_gitlab_ci_path(path) {
            let (u, snips) =
                ci::analyze_gitlab_ci_with_snippets(path, src, files, limits, known_rule_ids);
            if !snips.is_empty() {
                snippets.entry(path.clone()).or_default().extend(snips);
            }
            units.push(u);
        } else if is_bicep_path(path) {
            units.push(cloudformation::analyze_bicep_with_rules(
                path,
                src,
                limits,
                known_rule_ids,
            ));
        } else if is_ansible_path(path) {
            units.push(schema::analyze_ansible(path, src, files, limits));
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && cloudformation::looks_like_arm_template(src)
        {
            units.push(cloudformation::analyze_arm_template_with_rules(
                path,
                src,
                limits,
                known_rule_ids,
            ));
        } else if (is_k8s_manifest_path(path)
            || path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json")))
            && cloudformation::looks_like_cloudformation(src)
        {
            units.push(cloudformation::analyze_cloudformation_with_rules(
                path,
                src,
                files,
                limits,
                known_rule_ids,
            ));
        } else if (is_k8s_manifest_path(path)
            || path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json")))
            && schema::looks_like_openapi(src)
        {
            units.push(schema::analyze_openapi_schema(path, src, limits));
        } else if is_k8s_manifest_path(path) && k8s::looks_like_k8s_manifest(src) {
            let unit = k8s::analyze_k8s_documents(
                path,
                src,
                None,
                Some(path.parent().unwrap_or("root").to_string()),
                known_rule_ids,
            );
            standalone_k8s_units
                .entry(path.parent().unwrap_or("root"))
                .or_default()
                .push(unit);
        }
    }
    for (dir, mut group) in standalone_k8s_units {
        k8s::annotate_k8s_cross_resource_facts(&mut group);
        if broken_kustomize_dirs.contains(dir) {
            k8s::invalidate_policy_absence(&mut group);
        }
        units.append(&mut group);
    }
    schema::validate_local_crds(&mut units, files);

    // 4. Terraform / OpenTofu workspace modules (`.tf` + `.tfvars`) + separate Plan JSON inputs.
    let mut tf_units = terraform::analyze_terraform_workspace(files, limits, known_rule_ids);
    units.append(&mut tf_units);
    for (path, src) in files {
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && terraform::looks_like_terraform_plan_json(src)
        {
            units.push(terraform::analyze_terraform_plan_json(path, src, limits));
        }
    }

    // 4. Dockerfiles / Containerfiles, Bake, Compose, and apko.
    let mut builds = docker::BuildInputs::new();
    for (path, src) in files {
        if is_dockerfile_path(path) {
            let empty_args = DetMap::new();
            let (u, snips) = docker::analyze_dockerfile_for_target_with_snippets(
                path,
                src,
                None,
                &empty_args,
                None,
                limits,
                known_rule_ids,
            );
            if !snips.is_empty() {
                snippets.entry(path.clone()).or_default().extend(snips);
            }
            units.push(u);
        } else if is_docker_bake_path(path) {
            units.push(docker::analyze_docker_bake_inputs(
                path,
                src,
                files,
                limits,
                &mut builds,
            ));
        } else if is_compose_path(path) {
            units.push(docker::analyze_compose_inputs(
                path,
                src,
                files,
                limits,
                &mut builds,
            ));
        } else if is_apko_path(path) {
            units.push(docker::analyze_apko(path, src, limits));
        }
    }

    build_graph::resolve(&mut units, files, builds, limits);
    units.sort_by(|a, b| a.path.cmp(&b.path));

    // Enforce workspace-wide graph node and edge budgets deterministically while preserving
    // already-extracted resources (and therefore proven positive findings).
    let mut total_nodes = 0usize;
    let mut total_edges = 0usize;
    let mut budget_hit = false;
    for unit in &mut units {
        if total_nodes >= limits.max_graph_nodes {
            if !unit.resources.is_empty() {
                unit.resources.clear();
                budget_hit = true;
                unit.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!(
                        "Workspace IaC graph node limit exceeded ({})",
                        limits.max_graph_nodes
                    ),
                ));
            }
            continue;
        }
        if total_nodes + unit.resources.len() > limits.max_graph_nodes {
            let keep = limits.max_graph_nodes.saturating_sub(total_nodes);
            unit.resources.truncate(keep);
            budget_hit = true;
            unit.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!(
                    "Workspace IaC graph node limit exceeded ({})",
                    limits.max_graph_nodes
                ),
            ));
        }
        total_nodes += unit.resources.len();

        let mut unit_edge_truncated = false;
        for res in &mut unit.resources {
            if total_edges + res.edges.len() > limits.max_graph_edges {
                let keep = limits.max_graph_edges.saturating_sub(total_edges);
                res.edges.truncate(keep);
                unit_edge_truncated = true;
                budget_hit = true;
            }
            total_edges += res.edges.len();
        }
        if unit_edge_truncated {
            unit.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!(
                    "Workspace IaC graph edge limit exceeded ({})",
                    limits.max_graph_edges
                ),
            ));
        }
    }
    if budget_hit {
        k8s::invalidate_policy_absence(&mut units);
        terraform::invalidate_terraform_absence_for_inputs(&mut units, true, &[], &[]);
        for unit in &mut units {
            unit.boundary_notices.sort();
            unit.boundary_notices.dedup();
        }
    }

    (units, snippets)
}
