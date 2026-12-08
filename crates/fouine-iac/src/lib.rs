#![forbid(unsafe_code)]

use fouine_core::{DetMap, FuelLimits, RepoPath};
use fouine_ir::UnitFacts;

pub mod docker;
pub mod helm;
pub mod k8s;
pub mod terraform;

pub use docker::analyze_dockerfile;
pub use helm::{HelmChartInput, ProvenancedString, render_helm_chart};
pub use k8s::{analyze_k8s_documents, evaluate_k8s_cross_resource_graph};
pub use terraform::{analyze_terraform_workspace, parse_tfvars};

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
        k8s::analyze_kustomize_overlays(files, &handled_by_helm, known_rule_ids);
    k8s::evaluate_k8s_cross_resource_graph(&mut kustomize_units);
    units.append(&mut kustomize_units);

    // 3. Standalone Kubernetes YAML files (not inside a Helm chart's templates/).
    let mut standalone_k8s_units: Vec<UnitFacts> = Vec::new();
    for (path, src) in files {
        if handled_by_helm.contains(path) {
            continue;
        }
        let ext = path.extension().unwrap_or("");
        if matches!(ext, "yaml" | "yml") && k8s::looks_like_k8s_manifest(src) {
            let unit = k8s::analyze_k8s_documents(
                path,
                src,
                None,
                Some(path.parent().unwrap_or("root").to_string()),
                known_rule_ids,
            );
            standalone_k8s_units.push(unit);
        }
    }
    k8s::evaluate_k8s_cross_resource_graph(&mut standalone_k8s_units);
    units.append(&mut standalone_k8s_units);

    // 3. Terraform / OpenTofu workspace modules (`.tf` + `.tfvars`).
    let mut tf_units = terraform::analyze_terraform_workspace(files, limits, known_rule_ids);
    units.append(&mut tf_units);

    // 4. Dockerfiles / Containerfiles.
    for (path, src) in files {
        let fname = path.file_name();
        if fname == "Dockerfile"
            || fname.starts_with("Dockerfile.")
            || fname.ends_with(".Dockerfile")
            || fname == "Containerfile"
            || fname.starts_with("Containerfile.")
        {
            units.push(docker::analyze_dockerfile(path, src, known_rule_ids));
        }
    }

    units.sort_by(|a, b| a.path.cmp(&b.path));
    units
}
