use fouine_core::{ContentDigest, DetMap, FuelLimits, RepoPath};
use fouine_iac::{
    IacInvocationKey, analyze_apko, analyze_compose, analyze_docker_bake,
    analyze_dockerfile_for_target, analyze_helm_release_with_overrides, analyze_iac_workspace,
};

fn rp(s: &str) -> RepoPath {
    RepoPath::new(s).unwrap()
}

fn find_res<'a>(
    units: &'a [fouine_ir::UnitFacts],
    kind: &str,
    name: &str,
) -> &'a fouine_ir::ResourceNode {
    units
        .iter()
        .flat_map(|u| &u.resources)
        .find(|r| r.kind == kind && r.name == name)
        .unwrap_or_else(|| panic!("missing resource {kind}/{name}"))
}

#[test]
fn iac_invocation_key_tracks_workspace_target_platform_inputs_and_overrides() {
    let mut digests = DetMap::new();
    digests.insert(
        rp("values.yaml"),
        ContentDigest::hash("fouine.src.v1", &[b"a: 1"]),
    );
    let base = IacInvocationKey {
        workspace: "/repo".into(),
        target: "prod".into(),
        platform: Some("linux/amd64".into()),
        input_digests: digests.clone(),
        ordered_overrides: vec![("k".into(), "1".into()), ("k".into(), "2".into())],
    };
    let same = base.clone();
    assert_eq!(base.digest(), same.digest());

    let mut diff_platform = base.clone();
    diff_platform.platform = Some("linux/arm64".into());
    assert_ne!(base.digest(), diff_platform.digest());

    let mut diff_order = base.clone();
    diff_order.ordered_overrides.reverse();
    assert_ne!(base.digest(), diff_order.digest());

    let mut diff_input = base.clone();
    diff_input.input_digests.insert(
        rp("values.yaml"),
        ContentDigest::hash("fouine.src.v1", &[b"a: 2"]),
    );
    assert_ne!(base.digest(), diff_input.digest());
}

#[test]
fn dockerfile_target_selection_arg_scope_user_inheritance_copy_and_intermediate_secrets() {
    let src = r#"ARG BASE=alpine:3.20
FROM ${BASE} AS builder
ARG APP_USER=app
USER ${APP_USER}
ENV BUILD_SECRET=tok_demo_123
FROM builder AS runtime
ARG APP_USER
COPY --from=builder /out/bin /bin/app
FROM scratch AS unused_final
"#;
    let mut build_args = DetMap::new();
    build_args.insert("APP_USER".into(), "nobody".into());
    let unit = analyze_dockerfile_for_target(
        &rp("Dockerfile"),
        src,
        Some("runtime"),
        &build_args,
        Some("linux/amd64"),
        FuelLimits::default(),
        None,
    );
    let builder = unit
        .resources
        .iter()
        .find(|r| r.kind == "DockerStage" && r.name == "builder")
        .unwrap();
    let runtime = unit
        .resources
        .iter()
        .find(|r| r.kind == "DockerStage" && r.name == "runtime")
        .unwrap();
    let unused = unit
        .resources
        .iter()
        .find(|r| r.kind == "DockerStage" && r.name == "unused_final")
        .unwrap();

    assert_eq!(builder.attributes["base_image"], "alpine:3.20");
    assert_eq!(builder.attributes["user"], "nobody");
    assert_eq!(builder.attributes["user_known"], "true");
    assert_eq!(runtime.attributes["is_selected_stage"], "true");
    assert_eq!(runtime.attributes["is_final_stage"], "false");
    assert_eq!(runtime.attributes["user"], "nobody");
    assert_eq!(runtime.attributes["platform"], "linux/amd64");
    assert!(
        runtime
            .edges
            .iter()
            .any(|e| e.relation == "inherits_from" && e.target_name == "builder")
    );
    assert_eq!(unused.attributes["is_final_stage"], "true");
    assert_eq!(unused.attributes["is_selected_stage"], "false");
    assert_eq!(unused.attributes["user_known"], "false");

    let env_instr = unit
        .resources
        .iter()
        .find(|r| {
            r.kind == "DockerInstruction"
                && r.attributes.get("instruction").map(String::as_str) == Some("ENV")
        })
        .unwrap();
    assert_eq!(env_instr.attributes["is_intermediate_stage"], "true");

    let copy_instr = unit
        .resources
        .iter()
        .find(|r| {
            r.kind == "DockerInstruction"
                && r.attributes.get("instruction").map(String::as_str) == Some("COPY")
        })
        .unwrap();
    assert!(
        copy_instr
            .edges
            .iter()
            .any(|e| e.relation == "copies_from" && e.target_name == "builder")
    );
}

#[test]
fn bake_compose_and_apko_connect_local_edges_and_detect_tag_collisions() {
    let mut files = DetMap::new();
    files.insert(rp("app/Dockerfile"), "FROM alpine:3.20 AS prod\n".into());
    let bake_hcl = r#"
target "api" {
  context = "./app"
  dockerfile = "Dockerfile"
  target = "prod"
  platforms = ["linux/amd64", "linux/arm64"]
  tags = ["ghcr.io/acme/app:latest"]
  matrix = {
    variant = ["a", "b"]
  }
}
target "dup" {
  context = "./app"
  dockerfile = "Dockerfile"
  tags = ["ghcr.io/acme/app:latest"]
}
"#;
    let bake = analyze_docker_bake(
        &rp("docker-bake.hcl"),
        bake_hcl,
        &files,
        FuelLimits::default(),
    );
    let api = find_res(std::slice::from_ref(&bake), "DockerBakeTarget", "api");
    let dup = find_res(std::slice::from_ref(&bake), "DockerBakeTarget", "dup");
    assert_eq!(api.attributes["tag_collision"], "true");
    assert_eq!(dup.attributes["tag_collision"], "true");
    assert_eq!(api.attributes["local_dockerfile_found"], "true");
    assert_eq!(api.attributes["platforms"], "linux/amd64,linux/arm64");
    assert!(
        api.edges
            .iter()
            .any(|e| e.relation == "builds_dockerfile" && e.target_name == "app/Dockerfile")
    );

    let compose_yaml = r#"services:
  web:
    build:
      context: ./app
      dockerfile: Dockerfile
      target: prod
      platforms: [linux/amd64]
"#;
    let compose = analyze_compose(
        &rp("compose.yaml"),
        compose_yaml,
        &files,
        FuelLimits::default(),
    );
    let web = find_res(std::slice::from_ref(&compose), "ComposeService", "web");
    assert_eq!(web.attributes["local_dockerfile_found"], "true");
    assert!(
        web.edges
            .iter()
            .any(|e| e.relation == "builds_dockerfile" && e.target_name == "app/Dockerfile")
    );

    let apko_yaml = r#"contents:
  packages:
    - busybox
    - ca-certificates
accounts:
  run-as: 65532
archs:
  - x86_64
  - aarch64
"#;
    let apko = analyze_apko(&rp("apko.yaml"), apko_yaml, FuelLimits::default());
    let cfg = find_res(std::slice::from_ref(&apko), "ApkoConfig", "apko.yaml");
    assert_eq!(cfg.attributes["run_as"], "65532");
    assert_eq!(cfg.attributes["user_known"], "true");
    assert_eq!(cfg.attributes["platforms"], "x86_64,aarch64");
    assert_eq!(cfg.attributes["package_count"], "2");
}

#[test]
fn helm_null_deletion_list_replacement_set_overrides_and_gitops_releases() {
    let mut files = DetMap::new();
    files.insert(rp("chart/Chart.yaml"), "name: demo\n".into());
    files.insert(
        rp("chart/values.yaml"),
        "security:\n  privileged: false\n  legacy: remove_me\nargs:\n  - a\n  - b\n".into(),
    );
    files.insert(
        rp("chart/values-prod.yaml"),
        "security:\n  legacy: null\nargs:\n  - only\n".into(),
    );
    files.insert(
        rp("chart/templates/pod.yaml"),
        r#"apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers:
  - name: app
    image: app:1
    securityContext:
      privileged: {{ .Values.security.privileged }}
    env:
    - name: LEGACY
      value: "{{ .Values.security.legacy }}"
    - name: ARGS
      value: "{{ join "," .Values.args }}"
"#
        .into(),
    );
    let ordered = vec![rp("chart/values-prod.yaml")];
    let set = vec![("security.privileged".into(), "true".into())];
    let units = analyze_helm_release_with_overrides(
        "chart",
        &files,
        "prod-rel",
        &ordered,
        &set,
        FuelLimits::default(),
        None,
    );
    let c = find_res(&units, "K8sContainer", "app");
    assert_eq!(c.deployment_unit.as_deref(), Some("helm:demo:prod-rel"));
    assert_eq!(c.attributes["privileged"], "true");

    // Flux HelmRelease & Argo CD Application render independently with gitops provenance.
    files.insert(
        rp("gitops/flux.yaml"),
        r#"apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: web-flux
spec:
  chart:
    spec:
      chart: ./chart
  values:
    security:
      privileged: true
"#
        .into(),
    );
    files.insert(
        rp("gitops/argo.yaml"),
        r#"apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: web-argo
spec:
  source:
    path: chart
    helm:
      valueFiles:
      - values-prod.yaml
      parameters:
      - name: security.privileged
        value: "true"
"#
        .into(),
    );
    let ws_units = analyze_iac_workspace(&files, FuelLimits::default(), None);
    assert!(
        ws_units.iter().flat_map(|u| &u.resources).any(|r| r
            .attributes
            .get("gitops_kind")
            .map(String::as_str)
            == Some("HelmRelease"))
    );
    assert!(
        ws_units.iter().flat_map(|u| &u.resources).any(|r| r
            .attributes
            .get("gitops_kind")
            .map(String::as_str)
            == Some("Application"))
    );
}

#[test]
fn k8s_container_overrides_pss_service_ingress_and_additive_netpol() {
    let mut files = DetMap::new();
    files.insert(
        rp("app/manifests.yaml"),
        r#"apiVersion: v1
kind: Pod
metadata:
  name: api
  namespace: prod
  labels:
    app: api
spec:
  os:
    name: linux
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  initContainers:
  - name: init
    image: busybox:1.36
    securityContext:
      runAsNonRoot: false
      runAsUser: 0
      allowPrivilegeEscalation: false
      capabilities:
        drop: [ALL]
  ephemeralContainers:
  - name: dbg
    image: busybox:1.36
  containers:
  - name: web
    image: app:1
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: [ALL]
---
apiVersion: v1
kind: Service
metadata:
  name: api-svc
  namespace: prod
spec:
  selector:
    app: api
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-ing
  namespace: prod
spec:
  rules:
  - http:
      paths:
      - path: /
        backend:
          service:
            name: api-svc
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ingress-only
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
"#
        .into(),
    );
    let units = analyze_iac_workspace(&files, FuelLimits::default(), None);

    let init = find_res(&units, "K8sContainer", "init");
    assert_eq!(init.attributes["container_role"], "init");
    assert_eq!(init.attributes["runAsNonRoot"], "false");
    assert_eq!(init.attributes["runAsUser"], "0");
    assert_eq!(init.attributes["runAsGroup"], "2000");
    assert_eq!(init.attributes["pss_baseline_violation"], "false");
    assert_eq!(init.attributes["pss_restricted_violation"], "true");

    let dbg = find_res(&units, "K8sContainer", "dbg");
    assert_eq!(dbg.attributes["container_role"], "ephemeral");

    let web = find_res(&units, "K8sContainer", "web");
    assert_eq!(web.attributes["container_role"], "app");
    assert_eq!(web.attributes["pod_os"], "linux");
    assert_eq!(web.attributes["pss_restricted_violation"], "false");

    let pod = find_res(&units, "Pod", "api");
    assert_eq!(pod.attributes["has_ingress_network_policy"], "true");
    assert_eq!(pod.attributes["has_egress_network_policy"], "false");

    let svc = find_res(&units, "Service", "api-svc");
    assert!(
        svc.edges
            .iter()
            .any(|e| e.relation == "selects_workload" && e.target_name == "api")
    );
    let ing = find_res(&units, "Ingress", "api-ing");
    assert!(
        ing.edges
            .iter()
            .any(|e| e.relation == "routes_to_service" && e.target_name == "api-svc")
    );
}

#[test]
fn iac_invocation_key_and_provenance_wired_in_worker_and_lsp() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("chart/Chart.yaml").unwrap(),
        "apiVersion: v2\nname: web\nversion: 1.0.0\n".into(),
    );
    files.insert(
        RepoPath::new("chart/values.yaml").unwrap(),
        "privileged: false\n".into(),
    );
    files.insert(
        RepoPath::new("chart/templates/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext:\n        privileged: {{ .Values.privileged }}\n".into(),
    );

    let pack = fouine_rules::CompiledRulePack::embedded_default();
    let cfg = fouine_worker::ScanConfig::default();
    let out1 = fouine_worker::scan_workspace_in_memory(&files, &pack, &cfg);
    let out2 = fouine_worker::scan_workspace_in_memory(&files, &pack, &cfg);
    assert!(out1.iac_invocation_digest.is_some());
    assert_eq!(out1.iac_invocation_digest, out2.iac_invocation_digest);

    // Flipping companion values.yaml must change iac_invocation_digest and produce H-K8S-001.
    files.insert(
        RepoPath::new("chart/values.yaml").unwrap(),
        "privileged: true\n".into(),
    );
    let out3 = fouine_worker::scan_workspace_in_memory(&files, &pack, &cfg);
    assert_ne!(out1.iac_invocation_digest, out3.iac_invocation_digest);
    assert!(
        out3.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );

    let prov = fouine_iac::summarize_winning_provenance(&out3.units);
    assert!(
        prov.values().any(|v| v.contains("chart/values.yaml")),
        "expected winning provenance pointing to chart/values.yaml, got {:?}",
        prov
    );

    // LSP companion edit invalidation.
    let mut lsp = fouine_lsp::LspServerState::new("file:///repo", None);
    for (p, s) in &files {
        lsp.did_open_or_change(p.clone(), s.clone());
    }
    let pod_path = RepoPath::new("chart/templates/pod.yaml").unwrap();
    let before = lsp.did_save(&pod_path);
    assert!(before.values().flatten().any(|d| d.code == "H-K8S-001"));
    lsp.did_open_or_change(
        RepoPath::new("chart/values.yaml").unwrap(),
        "privileged: false\n".into(),
    );
    let after = lsp.did_save(&pod_path);
    assert!(!after.values().flatten().any(|d| d.code == "H-K8S-001"));
}

#[test]
fn disk_scan_discovers_bake_hcl_bicep_and_preserves_iac_invocation_digest() {
    let dir = std::env::temp_dir().join(format!("fouine-disc-{}", std::process::id()));
    let cache = dir.join(".cache");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("infra")).unwrap();
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(
        dir.join("docker-bake.hcl"),
        r#"
target "app" {
  dockerfile = "Dockerfile"
  tags = ["acme/app:1"]
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("infra/main.bicep"),
        "resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  location: 'westeurope'\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        r#"{"name":"demo","lockfileVersion":3,"packages":{}}"#,
    )
    .unwrap();

    let pack = fouine_rules::CompiledRulePack::embedded_default();
    let cfg = fouine_worker::ScanConfig {
        cache_dir: Some(cache),
        ..Default::default()
    };
    let cold = fouine_worker::scan_directory(&dir, &pack, &cfg).unwrap();
    assert!(cold.iac_invocation_digest.is_some());
    assert!(
        cold.units
            .iter()
            .any(|u| u.path.as_str() == "docker-bake.hcl")
    );
    assert!(
        cold.units
            .iter()
            .any(|u| u.path.as_str() == "infra/main.bicep")
    );

    let warm = fouine_worker::scan_directory(&dir, &pack, &cfg).unwrap();
    assert_eq!(warm.iac_invocation_digest, cold.iac_invocation_digest);

    // Changing unrelated package-lock.json must NOT alter iac_invocation_digest.
    std::fs::write(
        dir.join("package-lock.json"),
        r#"{"name":"demo","lockfileVersion":3,"packages":{"x":{}}}"#,
    )
    .unwrap();
    let after_json = fouine_worker::scan_directory(&dir, &pack, &cfg).unwrap();
    assert_eq!(after_json.iac_invocation_digest, cold.iac_invocation_digest);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bake_bounds_apply_to_emitted_targets_and_saturated_matrices() {
    let dimensions = (0..70)
        .map(|i| (format!("d{i}"), serde_json::json!(["a", "b"])))
        .collect::<serde_json::Map<_, _>>();
    let src =
        serde_json::json!({"target":{"a":{"tags":["x","x"]},"b":{"matrix":dimensions},"c":{}}});
    let unit = analyze_docker_bake(
        &rp("docker-bake.json"),
        &src.to_string(),
        &DetMap::new(),
        FuelLimits {
            max_iac_variants: 2,
            ..Default::default()
        },
    );
    assert_eq!(unit.resources.len(), 1);
    assert_eq!(unit.resources[0].attributes["tag_collision"], "false");
    assert_eq!(unit.boundary_notices.len(), 1);
    for malformed in [r#"target "broken" }"#, r#"target "open" {"#] {
        let unit = analyze_docker_bake(
            &rp("docker-bake.hcl"),
            malformed,
            &DetMap::new(),
            FuelLimits::default(),
        );
        assert!(!unit.boundary_notices.is_empty());
    }
}

#[test]
fn bake_confines_dockerfiles_and_preserves_inline_target_aliases() {
    let mut files = DetMap::new();
    files.insert(rp("Dockerfile"), "FROM scratch".into());
    let src = r#"target "app" {
  contexts = { base = "target:builder" }
  args = {
    context = "unrelated"
  }
}
target "escape" {
  context = "../outside"
}"#;
    let unit = analyze_docker_bake(&rp("docker-bake.hcl"), src, &files, FuelLimits::default());
    let app = &unit.resources[0];
    assert_eq!(app.attributes["local_dockerfile_found"], "true");
    assert!(
        app.edges.iter().any(|edge| edge.target_name == "builder"
            && edge.target_namespace.as_deref() == Some("base"))
    );
    assert!(unit.resources[1].edges.is_empty());
    assert_eq!(unit.boundary_notices.len(), 1);
    let compose = analyze_compose(
        &rp("compose.yaml"),
        "services:\n  app:\n    build: /external\n",
        &files,
        FuelLimits::default(),
    );
    assert_eq!(compose.boundary_notices.len(), 1);
}
