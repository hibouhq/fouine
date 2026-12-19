#![forbid(unsafe_code)]

use fouine_core::{DetMap, DiagnosticCode, FuelLimits, RepoPath};
use fouine_ir::UnitFacts;

pub mod docker;
pub mod helm;
pub mod k8s;
pub mod terraform;

pub use docker::{analyze_dockerfile, analyze_dockerfile_with_limits};
pub use helm::{HelmChartInput, ProvenancedString, render_helm_chart};
pub use k8s::{analyze_k8s_documents, annotate_k8s_cross_resource_facts};
pub use terraform::{analyze_terraform_workspace, parse_tfvars};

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

pub fn is_iac_input_path(path: &RepoPath) -> bool {
    is_dockerfile_path(path)
        || is_terraform_path(path)
        || is_helm_input_path(path)
        || is_kustomize_input_path(path)
}

/// Runs all unified IaC analyzers (`Helm`, `Kubernetes`/`Kustomize`, `Terraform`/`OpenTofu`,
/// `Dockerfile`) over a workspace file map, returning `UnitFacts` containing `ResourceNode`s,
/// dual-location `OriginSpan` findings, and `fouine.boundary.*` notices (`ADR-008`).
pub fn analyze_iac_workspace(
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&fouine_core::DetSet<String>>,
) -> Vec<UnitFacts> {
    let mut units: Vec<UnitFacts> = Vec::new();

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

    // 3. Standalone Kubernetes YAML files (not inside a Helm chart's templates/).
    let mut standalone_k8s_units = DetMap::<&str, Vec<UnitFacts>>::new();
    for (path, src) in files {
        if handled_by_helm.contains(path) {
            continue;
        }
        if is_k8s_manifest_path(path) && k8s::looks_like_k8s_manifest(src) {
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

    // 3. Terraform / OpenTofu workspace modules (`.tf` + `.tfvars`).
    let mut tf_units = terraform::analyze_terraform_workspace(files, limits, known_rule_ids);
    units.append(&mut tf_units);

    // 4. Dockerfiles / Containerfiles.
    for (path, src) in files {
        if is_dockerfile_path(path) {
            units.push(docker::analyze_dockerfile_with_limits(
                path,
                src,
                limits,
                known_rule_ids,
            ));
        }
    }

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

    units
}
