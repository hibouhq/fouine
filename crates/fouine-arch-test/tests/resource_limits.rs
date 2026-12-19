use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fouine_core::{DetMap, DiagnosticCode, FuelLimits, RepoPath, SkipReason};
use fouine_iac::analyze_iac_workspace;
use fouine_rules::CompiledRulePack;
use fouine_sarif::{HibouCoverage, SarifBuildInput, SarifLog, ScanNotification};
use fouine_worker::{ScanConfig, scan_directory, scan_workspace_in_memory};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fouine-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn default_pack() -> CompiledRulePack {
    CompiledRulePack::embedded_default()
}

fn has_boundary(notifs: &[ScanNotification], code: DiagnosticCode) -> bool {
    notifs.iter().any(|n| match n {
        ScanNotification::BoundaryUnresolved { descriptor_id, .. } => {
            descriptor_id == code.as_str()
        }
        _ => false,
    })
}

fn unit_has_boundary(units: &[fouine_ir::UnitFacts], code: DiagnosticCode) -> bool {
    units
        .iter()
        .any(|u| u.boundary_notices.iter().any(|(id, _)| id == code.as_str()))
}

#[test]
fn workspace_byte_and_file_limits_preserve_proven_positives_and_report_empty_gaps() {
    let pack = default_pack();
    let dir = TempDir::new("ws-limits");
    let bad_docker = "FROM alpine:latest\nUSER root\n";
    fs::write(dir.path().join("Dockerfile"), bad_docker).unwrap();
    fs::write(
        dir.path().join("z_pad1.go"),
        format!("package p\n// {}\n", "a".repeat(200)),
    )
    .unwrap();
    fs::write(
        dir.path().join("z_pad2.go"),
        format!("package p\n// {}\n", "b".repeat(200)),
    )
    .unwrap();

    // 1. Tight workspace byte limit (cold + cached disk scan)
    let cfg_bytes = ScanConfig {
        cache_dir: Some(dir.path().join(".fouine-cache-b")),
        limits: FuelLimits {
            max_workspace_bytes: 120,
            ..Default::default()
        },
        ..Default::default()
    };
    for _ in 0..2 {
        let out = scan_directory(dir.path(), &pack, &cfg_bytes).unwrap();
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-DOCKER-002"),
            "proven positive within byte budget must survive truncation"
        );
        assert!(
            has_boundary(&out.notifications, DiagnosticCode::ResourceBudgetExceeded),
            "expected resource_budget_exceeded: {:?}",
            out.notifications
        );
        assert!(
            out.notifications.iter().any(|n| matches!(
                n,
                ScanNotification::FileSkipped {
                    reason: SkipReason::ResourceLimit,
                    ..
                }
            )),
            "expected FileSkipped(ResourceLimit): {:?}",
            out.notifications
        );
    }

    // 2. Tight workspace file limit (in-memory)
    let mut files = DetMap::new();
    files.insert(RepoPath::new("Dockerfile").unwrap(), bad_docker.into());
    files.insert(
        RepoPath::new("z_pad1.go").unwrap(),
        "package p\nfunc a() {}\n".into(),
    );
    files.insert(
        RepoPath::new("z_pad2.go").unwrap(),
        "package p\nfunc b() {}\n".into(),
    );
    let cfg_files = ScanConfig {
        limits: FuelLimits {
            max_workspace_files: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let mem_out = scan_workspace_in_memory(&files, &pack, &cfg_files);
    assert!(
        mem_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-DOCKER-002")
    );
    assert!(has_boundary(
        &mem_out.notifications,
        DiagnosticCode::ResourceBudgetExceeded
    ));

    // 3. Empty findings + truncation must still report incomplete coverage
    let empty_dir = TempDir::new("ws-empty-gap");
    fs::write(
        empty_dir.path().join("a.go"),
        format!("package p\n// {}\n", "x".repeat(200)),
    )
    .unwrap();
    fs::write(
        empty_dir.path().join("b.go"),
        format!("package p\n// {}\n", "y".repeat(200)),
    )
    .unwrap();
    let empty_out = scan_directory(
        empty_dir.path(),
        &pack,
        &ScanConfig {
            limits: FuelLimits {
                max_workspace_bytes: 100,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(empty_out.findings.is_empty());
    assert!(has_boundary(
        &empty_out.notifications,
        DiagnosticCode::ResourceBudgetExceeded
    ));
    let sarif_json = serde_json::to_value(&empty_out.sarif).unwrap();
    let notifs = sarif_json["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert!(!notifs.is_empty(), "empty results must keep notifications");
    assert!(
        notifs.iter().any(|n| n["descriptor"]["id"]
            == DiagnosticCode::ResourceBudgetExceeded.as_str()
            && n.get("locations")
                .is_none_or(|l| l.as_array().is_some_and(Vec::is_empty))),
        "workspace-wide boundary should omit location URI: {notifs:?}"
    );
}

#[test]
fn memory_budget_caps_workspace_bytes_and_preserves_positives() {
    let pack = default_pack();
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:latest\nUSER root\n".into(),
    );
    files.insert(
        RepoPath::new("z_huge.go").unwrap(),
        format!("package p\n// {}\n", "z".repeat(400)),
    );
    let mut cfg = ScanConfig::default();
    cfg.budget.max_memory_bytes = Some(200); // caps workspace bytes at 100
    let out = scan_workspace_in_memory(&files, &pack, &cfg);
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-DOCKER-002")
    );
    assert!(has_boundary(
        &out.notifications,
        DiagnosticCode::ResourceBudgetExceeded
    ));
}

#[test]
fn adversarial_graph_join_fanout_hits_limit_and_keeps_positives() {
    let pack = default_pack();
    let mut files = DetMap::new();
    // 10 Pods sharing `sa`, 20 RoleBindings, 10 Roles granting secrets get -> massive fan-out.
    for i in 0..10 {
        files.insert(
            RepoPath::new(format!("pod_{i}.yaml")).unwrap(),
            format!(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p{i}\n  namespace: ns\nspec:\n  serviceAccountName: sa\n  containers:\n  - name: app\n    image: app:1\n"
            ),
        );
    }
    for i in 0..20 {
        files.insert(
            RepoPath::new(format!("rb_{i}.yaml")).unwrap(),
            format!(
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: rb{i}\n  namespace: ns\nroleRef:\n  kind: Role\n  name: secret-reader\nsubjects:\n- kind: ServiceAccount\n  name: sa\n"
            ),
        );
    }
    files.insert(
        RepoPath::new("role.yaml").unwrap(),
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: secret-reader\n  namespace: ns\nrules:\n- resources: [secrets]\n  verbs: [get]\n".into(),
    );
    let cfg = ScanConfig {
        limits: FuelLimits {
            max_graph_join_steps: 25,
            ..Default::default()
        },
        ..Default::default()
    };
    let out = scan_workspace_in_memory(&files, &pack, &cfg);
    assert!(
        has_boundary(&out.notifications, DiagnosticCode::GraphJoinLimit),
        "expected graph_join_limit boundary: {:?}",
        out.notifications
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-012"),
        "expected at least one proven RBAC finding before join budget ran out"
    );
}

#[test]
fn helm_cycles_deep_merge_and_variant_limits_preserve_valid_siblings() {
    let pack = default_pack();
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("chart/Chart.yaml").unwrap(),
        "name: demo\n".into(),
    );
    files.insert(RepoPath::new("chart/values.yaml").unwrap(), "a: 1\n".into());
    files.insert(
        RepoPath::new("chart/templates/_helpers.tpl").unwrap(),
        "{{- define \"cycA\" -}}{{ include \"cycB\" . }}{{- end -}}\n{{- define \"cycB\" -}}{{ include \"cycA\" . }}{{- end -}}\n".into(),
    );
    files.insert(
        RepoPath::new("chart/templates/cyclic.yaml").unwrap(),
        "{{ include \"cycA\" . }}\n".into(),
    );
    files.insert(
        RepoPath::new("chart/templates/bad.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: bad\nspec:\n  containers:\n  - name: app\n    image: app:latest\n    securityContext:\n      privileged: true\n".into(),
    );
    // Add extra overlays to trigger max_iac_variants
    for i in 0..4 {
        files.insert(
            RepoPath::new(format!("chart/values-{i}.yaml")).unwrap(),
            format!("idx: {i}\n"),
        );
    }
    let limits = FuelLimits {
        max_iac_variants: 2,
        max_helm_tpl_depth: 6,
        ..Default::default()
    };
    let mut units = analyze_iac_workspace(&files, limits, None);
    pack.evaluate_iac_graph_rules_with_limits(&mut units, limits);
    assert!(
        units
            .iter()
            .any(|u| u.path.as_str().ends_with("cyclic.yaml")
                && u.skipped == Some(SkipReason::ResourceLimit))
    );
    assert!(unit_has_boundary(&units, DiagnosticCode::IacVariantLimit));
    assert!(
        units
            .iter()
            .flat_map(|u| &u.ast_findings)
            .any(|f| f.rule_id == "H-K8S-001"),
        "valid sibling template finding must survive cyclic template"
    );

    // Deeply nested YAML overlay exceeding max_expr_depth
    let mut deep_files = DetMap::new();
    let mut nested = String::new();
    for i in 0..12 {
        nested.push_str(&format!("{}k{i}:\n", "  ".repeat(i)));
    }
    nested.push_str(&format!("{}leaf: true\n", "  ".repeat(12)));
    deep_files.insert(
        RepoPath::new("chart/Chart.yaml").unwrap(),
        "name: deep\n".into(),
    );
    deep_files.insert(RepoPath::new("chart/values.yaml").unwrap(), nested.clone());
    deep_files.insert(RepoPath::new("chart/values-prod.yaml").unwrap(), nested);
    deep_files.insert(
        RepoPath::new("chart/templates/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n    image: app:1\n".into(),
    );
    let deep_limits = FuelLimits {
        max_expr_depth: 4,
        ..Default::default()
    };
    let deep_units = analyze_iac_workspace(&deep_files, deep_limits, None);
    assert!(unit_has_boundary(
        &deep_units,
        DiagnosticCode::ResourceBudgetExceeded
    ));
}

#[test]
fn terraform_cycles_and_truncated_blocks_preserve_proven_findings() {
    let pack = default_pack();
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("mod_a/main.tf").unwrap(),
        r#"module "b" {
  source = "../mod_b"
  x = local.p
}
locals {
  p = local.q
  q = local.p
}
resource "aws_ebs_volume" "bad" {
  encrypted = false
}
resource "aws_s3_bucket" "broken" {
  bucket = "unclosed"
"#
        .into(),
    );
    files.insert(
        RepoPath::new("mod_b/main.tf").unwrap(),
        r#"module "a" {
  source = "../mod_a"
}
"#
        .into(),
    );
    let cfg = ScanConfig {
        limits: FuelLimits {
            max_expr_depth: 8,
            ..Default::default()
        },
        ..Default::default()
    };
    let out = scan_workspace_in_memory(&files, &pack, &cfg);
    assert!(
        has_boundary(&out.notifications, DiagnosticCode::TerraformModuleCycle),
        "expected module cycle boundary: {:?}",
        out.notifications
    );
    assert!(
        has_boundary(&out.notifications, DiagnosticCode::ResourceBudgetExceeded),
        "expected local cycle budget boundary: {:?}",
        out.notifications
    );
    assert!(
        has_boundary(&out.notifications, DiagnosticCode::IncompleteTerraformBlock),
        "expected incomplete_terraform_block boundary: {:?}",
        out.notifications
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-TF-006"),
        "valid vulnerable EBS resource must still be reported"
    );
}

#[test]
fn kustomize_invalid_and_deep_overlays_emit_boundaries() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("bad/kustomization.yaml").unwrap(),
        "resources: [invalid\n".into(),
    );
    files.insert(
        RepoPath::new("missing/kustomization.yaml").unwrap(),
        "resources:\n- base.yaml\npatches:\n- path: absent.yaml\n".into(),
    );
    let mut nested =
        String::from("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n");
    for i in 0..8 {
        nested.push_str(&format!("{}d{i}:\n", "  ".repeat(i + 1)));
    }
    nested.push_str(&format!("{}v: 1\n", "  ".repeat(9)));
    files.insert(
        RepoPath::new("deep/kustomization.yaml").unwrap(),
        "resources:\n- base.yaml\npatchesStrategicMerge:\n- patch.yaml\n".into(),
    );
    files.insert(RepoPath::new("deep/base.yaml").unwrap(), nested.clone());
    files.insert(RepoPath::new("deep/patch.yaml").unwrap(), nested);

    let limits = FuelLimits {
        max_expr_depth: 4,
        ..Default::default()
    };
    let units = analyze_iac_workspace(&files, limits, None);
    assert!(unit_has_boundary(
        &units,
        DiagnosticCode::InvalidKustomization
    ));
    assert!(unit_has_boundary(
        &units,
        DiagnosticCode::ResourceBudgetExceeded
    ));
}

#[test]
fn fouineignore_limits_cache_invalidation_and_lsp_updates() {
    let pack = default_pack();
    let dir = TempDir::new("ignore-limits");
    fs::write(
        dir.path().join("Dockerfile"),
        "FROM alpine:latest\nUSER root\n",
    )
    .unwrap();
    fs::write(dir.path().join("other.go"), "package p\nfunc ok() {}\n").unwrap();

    // 1. Oversized .fouineignore emits ignore_file_limit
    fs::write(dir.path().join(".fouineignore"), "ignored.go\n".repeat(32)).unwrap();
    let over_out = scan_directory(
        dir.path(),
        &pack,
        &ScanConfig {
            limits: FuelLimits {
                max_ignore_file_bytes: 32,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(has_boundary(
        &over_out.notifications,
        DiagnosticCode::IgnoreFileLimit
    ));

    // 2. Normal .fouineignore invalidates snapshot cache and populates excludedPaths
    fs::remove_file(dir.path().join(".fouineignore")).unwrap();
    let cfg = ScanConfig {
        cache_dir: Some(dir.path().join(".fouine")),
        ..Default::default()
    };
    let clean = scan_directory(dir.path(), &pack, &cfg).unwrap();
    assert!(
        clean.sarif.runs[0]
            .properties
            .as_ref()
            .unwrap()
            .hibou_coverage
            .excluded_paths
            .is_empty()
    );
    fs::write(dir.path().join(".fouineignore"), "other.go\n").unwrap();
    let ignored = scan_directory(dir.path(), &pack, &cfg).unwrap();
    let excluded = &ignored.sarif.runs[0]
        .properties
        .as_ref()
        .unwrap()
        .hibou_coverage
        .excluded_paths;
    assert!(
        excluded.iter().any(|p| p.contains("other.go")),
        "expected .fouineignore pattern in excludedPaths: {excluded:?}"
    );

    // 3. LSP picks up .fouineignore changes via handle_watched_files
    let mut ide = fouine_lsp::LspServerState::new(format!("file://{}", dir.path().display()), None);
    ide.index_workspace_from_disk();
    assert_eq!(ide.local_status_json()["incompleteCoverage"], true);
    fs::remove_file(dir.path().join(".fouineignore")).unwrap();
    ide.handle_watched_files(&[(
        format!("file://{}", dir.path().join(".fouineignore").display()),
        3,
    )]);
    assert_eq!(ide.local_status_json()["incompleteCoverage"], false);
}

#[test]
fn skip_reason_timeout_and_per_finding_dependencies_in_sarif() {
    let pack = default_pack();
    // 1. SkipReason::Timeout -> fouine.skip.timeout
    let log = SarifLog::from_scan(&SarifBuildInput {
        engine_version: "0.1.0",
        engine_digest: fouine_core::ContentDigest::zero(),
        rulepack_digest: fouine_core::ContentDigest::zero(),
        rulepacks: &[],
        findings: &[],
        notifications: &[ScanNotification::FileSkipped {
            path: RepoPath::new("slow.java").unwrap(),
            reason: SkipReason::Timeout,
            detail: "timed out".into(),
        }],
        coverage: HibouCoverage {
            mode: "full".into(),
            effective_scope: "full".into(),
            base_commit_sha: None,
            base_manifest_digest: None,
            rulepack_digest: format!("blake3:{}", fouine_core::ContentDigest::zero().to_hex()),
            total_units: 1,
            recomputed_units: 1,
            recomputed_sccs: 0,
            early_cutoff_hits: 0,
            excluded_paths: Vec::new(),
            target_paths: Vec::new(),
        },
        execution_successful: true,
    });
    let json = serde_json::to_value(&log).unwrap();
    assert_eq!(
        json["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["descriptor"]["id"],
        "fouine.skip.timeout"
    );

    // 2. Verify fouineDependencies across finding kinds
    let mut files = DetMap::new();
    // CST + H-META-001
    files.insert(
        RepoPath::new("app.go").unwrap(),
        "package p\nimport \"crypto/tls\"\n// #nosec H-GO-999 -- bad id\nvar _ = &tls.Config{InsecureSkipVerify: true}\n".into(),
    );
    // Dockerfile
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:latest\nUSER app\n".into(),
    );
    // Standalone K8s single-file (H-K8S-001) + directory-scoped (H-K8S-014)
    files.insert(
        RepoPath::new("k8s/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: team\n  labels:\n    app: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n    securityContext:\n      privileged: true\n".into(),
    );
    files.insert(
        RepoPath::new("k8s/policy.yaml").unwrap(),
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\n  namespace: team\nspec:\n  podSelector:\n    matchLabels:\n      app: other\n".into(),
    );
    // Helm chart
    files.insert(
        RepoPath::new("chart/Chart.yaml").unwrap(),
        "name: demo\n".into(),
    );
    files.insert(RepoPath::new("chart/values.yaml").unwrap(), "{}\n".into());
    files.insert(
        RepoPath::new("chart/templates/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: hp\nspec:\n  containers:\n  - name: c\n    image: app:1\n    securityContext:\n      privileged: true\n".into(),
    );
    // Terraform
    files.insert(
        RepoPath::new("infra/main.tf").unwrap(),
        "resource \"aws_ebs_volume\" \"v\" {\n  encrypted = false\n}\n".into(),
    );
    // Secret (H-SEC-001)
    files.insert(
        RepoPath::new("config.env").unwrap(),
        "TOKEN=hibou_pat_1234567890abcdef1234567890abcdef\n".into(),
    );
    // Cross-file taint (Go)
    files.insert(
        RepoPath::new("src/main.go").unwrap(),
        "package main\nimport (\n  \"net/http\"\n  \"os/exec\"\n)\nfunc h(w http.ResponseWriter, r *http.Request) {\n  c := r.URL.Query().Get(\"c\")\n  exec.Command(\"sh\", \"-c\", c).Run()\n}\n".into(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let sarif = serde_json::to_value(&out.sarif).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let dep_for = |rule_id: &str| {
        results
            .iter()
            .find(|r| r["ruleId"] == rule_id)
            .map(|r| r["properties"]["fouineDependencies"].clone())
            .unwrap_or_else(|| panic!("missing finding {rule_id} in {results:?}"))
    };

    assert_eq!(dep_for("H-GO-008")["scope"], "file");
    assert_eq!(dep_for("H-META-001")["scope"], "file");
    assert_eq!(dep_for("H-DOCKER-002")["scope"], "file");
    let k8s_single_dep = results
        .iter()
        .find(|r| {
            r["ruleId"] == "H-K8S-001"
                && r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    == "k8s/pod.yaml"
        })
        .map(|r| r["properties"]["fouineDependencies"].clone())
        .expect("missing standalone k8s H-K8S-001 finding");
    assert_eq!(k8s_single_dep["scope"], "file");
    assert_eq!(dep_for("H-K8S-014")["scope"], "directory");
    assert_eq!(dep_for("H-K8S-014")["scopePath"], "k8s");
    assert_eq!(dep_for("H-TF-006")["scope"], "workspace");
    assert_eq!(dep_for("H-GO-002")["scope"], "workspace");
    if results.iter().any(|r| r["ruleId"] == "H-SEC-001") {
        assert_eq!(dep_for("H-SEC-001")["scope"], "file");
    }
    let helm_dep = results
        .iter()
        .find(|r| {
            r["ruleId"] == "H-K8S-001"
                && r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    == "chart/templates/pod.yaml"
        })
        .map(|r| r["properties"]["fouineDependencies"].clone())
        .expect("missing Helm H-K8S-001 finding");
    assert_eq!(helm_dep["scope"], "directory");
    assert_eq!(helm_dep["scopePath"], "chart");
}

#[test]
fn scoped_iac_invalidation_and_lsp_clears_cached_iac_on_delete() {
    let pack = default_pack();
    let dir = TempDir::new("scoped-iac");
    fs::create_dir_all(dir.path().join("other")).unwrap();
    fs::write(
        dir.path().join("pod.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: team\n  labels:\n    app: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("policy.yaml"),
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\n  namespace: team\nspec:\n  podSelector:\n    matchLabels:\n      app: other\n",
    )
    .unwrap();

    let cfg = ScanConfig {
        limits: FuelLimits {
            max_file_bytes: 512,
            ..Default::default()
        },
        ..Default::default()
    };
    let has_gap = |out: &fouine_worker::ScanOutput| {
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    };

    // Skipping an unrelated huge code/YAML file in `other/`, or non-K8s files in the same dir,
    // keeps root H-K8S-014.
    fs::write(dir.path().join("other/huge.java"), "x".repeat(600)).unwrap();
    fs::write(dir.path().join("other/huge.yaml"), "y".repeat(600)).unwrap();
    for same_dir_non_k8s in ["huge.sh", "huge.tf", "Dockerfile.big", ".env.big"] {
        fs::write(dir.path().join(same_dir_non_k8s), "w".repeat(600)).unwrap();
    }
    let out = scan_directory(dir.path(), &pack, &cfg).unwrap();
    assert!(
        has_gap(&out),
        "unrelated skip in other/ or non-K8s same-dir file must keep root H-K8S-014"
    );
    for same_dir_non_k8s in ["huge.sh", "huge.tf", "Dockerfile.big", ".env.big"] {
        fs::remove_file(dir.path().join(same_dir_non_k8s)).unwrap();
    }

    // Skipping a file in the same directory withholds H-K8S-014.
    fs::write(dir.path().join("huge.yaml"), "z".repeat(600)).unwrap();
    let blocked = scan_directory(dir.path(), &pack, &cfg).unwrap();
    assert!(!has_gap(&blocked), "same-dir skip must withhold H-K8S-014");

    // LSP agrees and clears cached_iac when last IaC file is deleted.
    let mut ide = fouine_lsp::LspServerState::new(format!("file://{}", dir.path().display()), None);
    ide.config.limits = cfg.limits;
    ide.index_workspace_from_disk();
    assert!(
        !ide.last_findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    );
    fs::remove_file(dir.path().join("huge.yaml")).unwrap();
    fs::remove_file(dir.path().join("other/huge.java")).unwrap();
    fs::remove_file(dir.path().join("other/huge.yaml")).unwrap();
    ide.handle_watched_files(&[
        (
            format!("file://{}", dir.path().join("huge.yaml").display()),
            3,
        ),
        (
            format!("file://{}", dir.path().join("other/huge.java").display()),
            3,
        ),
        (
            format!("file://{}", dir.path().join("other/huge.yaml").display()),
            3,
        ),
    ]);
    assert!(
        ide.last_findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    );
    // Delete all IaC files -> cached_iac must be cleared and iacDiagnostics == 0.
    fs::remove_file(dir.path().join("pod.yaml")).unwrap();
    fs::remove_file(dir.path().join("policy.yaml")).unwrap();
    ide.handle_watched_files(&[
        (
            format!("file://{}", dir.path().join("pod.yaml").display()),
            3,
        ),
        (
            format!("file://{}", dir.path().join("policy.yaml").display()),
            3,
        ),
    ]);
    assert!(ide.cached_iac.is_none());
    assert_eq!(ide.local_status_json()["iacDiagnostics"], 0);
    assert_eq!(ide.local_status_json()["incompleteCoverage"], false);
}

#[test]
fn raw_byte_budget_is_stable_across_cache_and_gitignore_changes() {
    let dir = TempDir::new("admission");
    let pack = default_pack();
    let src = "FROM alpine:latest\r\nUSER root\r\n";
    fs::write(dir.path().join("Dockerfile"), src).unwrap();
    fs::write(dir.path().join("z.go"), "x").unwrap();
    let mut cfg = ScanConfig {
        limits: FuelLimits {
            max_workspace_bytes: src.len(),
            ..Default::default()
        },
        ..Default::default()
    };
    for _ in 0..3 {
        let out = scan_directory(dir.path(), &pack, &cfg).unwrap();
        assert!(out.notifications.iter().any(|n|matches!(n,ScanNotification::FileSkipped{path,reason:SkipReason::ResourceLimit,..} if path.as_str()=="z.go")));
        cfg.cache_dir = Some(dir.path().join(".fouine"));
    }
    fs::write(dir.path().join(".gitignore"), "z.go\nunused.go\n").unwrap();
    for _ in 0..2 {
        let out = scan_directory(dir.path(), &pack, &cfg).unwrap();
        assert_eq!(
            out.sarif.runs[0]
                .properties
                .as_ref()
                .unwrap()
                .hibou_coverage
                .excluded_paths,
            ["z.go"]
        );
    }
}

#[test]
fn missing_local_module_reports_a_boundary_without_leaking_its_source() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("main.tf").unwrap(),
        "module \"example\" {\n source = \"./private-input\"\n}\n".into(),
    );
    let units = analyze_iac_workspace(&files, FuelLimits::default(), None);
    assert!(unit_has_boundary(
        &units,
        DiagnosticCode::ExternalModuleUnresolved
    ));
    assert!(!format!("{:?}", units[0].boundary_notices).contains("private-input"));
}

#[test]
fn cached_scan_enforces_workspace_byte_budget_before_reading_over_budget_files() {
    let pack = default_pack();
    let dir = TempDir::new("pre-read-budget");
    let bad_docker = "FROM alpine:latest\nUSER root\n";
    fs::write(dir.path().join("Dockerfile"), bad_docker).unwrap();
    let over_path = dir.path().join("z_unreadable.go");
    fs::write(&over_path, format!("package p\n// {}\n", "x".repeat(200))).unwrap();

    #[cfg(unix)]
    struct RestoreMode(PathBuf);
    #[cfg(unix)]
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }
    #[cfg(unix)]
    let _restore = {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&over_path, fs::Permissions::from_mode(0o000));
        RestoreMode(over_path.clone())
    };
    let cfg = ScanConfig {
        cache_dir: Some(dir.path().join(".fouine-cache")),
        limits: FuelLimits {
            max_workspace_bytes: bad_docker.len(),
            ..Default::default()
        },
        ..Default::default()
    };
    for run_idx in 0..2 {
        let out = scan_directory(dir.path(), &pack, &cfg).unwrap();
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule_id.as_str() == "H-DOCKER-002"),
            "run {run_idx}: proven positive must survive"
        );
        assert!(
            has_boundary(&out.notifications, DiagnosticCode::ResourceBudgetExceeded),
            "run {run_idx}: expected resource_budget_exceeded: {:?}",
            out.notifications
        );
        assert!(
            out.notifications.iter().any(|n| matches!(
                n,
                ScanNotification::FileSkipped {
                    path,
                    reason: SkipReason::ResourceLimit,
                    ..
                } if path.as_str() == "z_unreadable.go"
            )),
            "run {run_idx}: expected z_unreadable.go skipped with ResourceLimit: {:?}",
            out.notifications
        );
        assert!(
            !out.notifications.iter().any(|n| matches!(
                n,
                ScanNotification::FileSkipped {
                    path,
                    reason: SkipReason::ParseError,
                    ..
                } if path.as_str() == "z_unreadable.go"
            )),
            "run {run_idx}: over-budget file must not be read"
        );
    }
}

#[test]
fn unrelated_exclusions_preserve_k8s_network_policy_absence_findings() {
    let pack = default_pack();
    let dir = TempDir::new("scoped-exclude-k8s");
    fs::create_dir_all(dir.path().join("k8s")).unwrap();
    fs::create_dir_all(dir.path().join("k8s_other")).unwrap();
    let pod_yaml = |name: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\n  namespace: team\n  labels:\n    app: {name}\nspec:\n  containers:\n  - name: c\n    image: app:1\n"
        )
    };
    let np_yaml = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\n  namespace: team\nspec:\n  podSelector:\n    matchLabels:\n      app: other\n";
    fs::write(dir.path().join("k8s/pod.yaml"), pod_yaml("web")).unwrap();
    fs::write(dir.path().join("k8s/policy.yaml"), np_yaml).unwrap();
    fs::write(dir.path().join("k8s_other/pod.yaml"), pod_yaml("api")).unwrap();
    fs::write(dir.path().join("k8s_other/policy.yaml"), np_yaml).unwrap();
    fs::write(dir.path().join(".env"), "KEY=val\n").unwrap();
    fs::write(dir.path().join("other.go"), "package p\nfunc ok() {}\n").unwrap();
    fs::write(dir.path().join(".gitignore"), ".env\nother.go\n").unwrap();

    let has_gap_in = |findings: &[fouine_taint::Finding], prefix: &str| {
        findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014" && f.path.as_str().starts_with(prefix))
    };

    // Unrelated .gitignore (.env, other.go) and vendor/** exclusion keep H-K8S-014 in both dirs.
    let cfg = ScanConfig {
        cache_dir: Some(dir.path().join(".fouine-cache")),
        exclude_paths: vec!["vendor/**".into()],
        ..Default::default()
    };
    for _ in 0..2 {
        let out = scan_directory(dir.path(), &pack, &cfg).unwrap();
        assert!(has_gap_in(&out.findings, "k8s/"));
        assert!(has_gap_in(&out.findings, "k8s_other/"));
    }

    // Excluding k8s/policy.yaml or k8s/** withholds H-K8S-014 in k8s/ while keeping k8s_other/.
    for excl in ["k8s/policy.yaml", "k8s/**"] {
        let sc = ScanConfig {
            cache_dir: Some(dir.path().join(".fouine-cache")),
            exclude_paths: vec![excl.into()],
            ..Default::default()
        };
        let out = scan_directory(dir.path(), &pack, &sc).unwrap();
        assert!(
            !has_gap_in(&out.findings, "k8s/"),
            "exclude {excl} must withhold k8s/ H-K8S-014"
        );
        assert!(
            has_gap_in(&out.findings, "k8s_other/"),
            "exclude {excl} must preserve k8s_other/ H-K8S-014"
        );
    }

    // LSP agrees with CLI/worker scoping.
    let mut ide = fouine_lsp::LspServerState::new(format!("file://{}", dir.path().display()), None);
    ide.config.exclude_paths = vec!["k8s/**".into()];
    ide.index_workspace_from_disk();
    assert!(!has_gap_in(&ide.last_findings, "k8s/"));
    assert!(has_gap_in(&ide.last_findings, "k8s_other/"));
    assert_eq!(ide.local_status_json()["incompleteCoverage"], true);
}

#[test]
fn terraform_companion_negative_joins_are_scoped_and_withhold_ambiguous_or_dynamic_cases() {
    let mut files = DetMap::new();
    // Module A: protected bucket with all 4 public access block flags = true.
    files.insert(
        RepoPath::new("mod_a/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "app" {
  bucket = "prod-app-bucket"
}
resource "aws_s3_bucket_public_access_block" "app" {
  bucket = aws_s3_bucket.app.id
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
"#
        .into(),
    );
    // Module B: same resource name `app`, NO companion -> must report false (mod_a must not mask it).
    files.insert(
        RepoPath::new("mod_b/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "app" {
  bucket = "dev-app-bucket"
}
"#
        .into(),
    );
    // Module C: dynamic companion bucket ref -> withhold absence + emit IncompletePolicyScope.
    files.insert(
        RepoPath::new("mod_c/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "dyn" {
  bucket = "dyn-bucket"
}
resource "aws_s3_bucket_public_access_block" "dyn" {
  bucket = var.target_bucket
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
"#
        .into(),
    );
    // Module D: ambiguous duplicate literal bucket names -> withhold absence.
    files.insert(
        RepoPath::new("mod_d/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "one" {
  bucket = "shared"
}
resource "aws_s3_bucket" "two" {
  bucket = "shared"
}
resource "aws_s3_bucket_public_access_block" "lit" {
  bucket = "shared"
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
"#
        .into(),
    );
    // Module E: unclosed block makes module E incomplete without affecting mod_b.
    files.insert(
        RepoPath::new("mod_e/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "safe_check" {
  bucket = "e-bucket"
}
resource "aws_s3_bucket" "broken" {
  bucket = "unclosed"
"#
        .into(),
    );
    // Module F: inline `#` comments must parse cleanly; empty SSE companion must not satisfy encryption.
    files.insert(
        RepoPath::new("mod_f/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "commented" {
  bucket = "commented-bucket" # primary bucket
}
resource "aws_s3_bucket_public_access_block" "commented" {
  bucket = aws_s3_bucket.commented.id # link by ref
  block_public_acls = true # enforced
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "empty" {
  bucket = aws_s3_bucket.commented.id
}
"#
        .into(),
    );
    // Module G: unquoted HCL references (data.*, random_pet.*) must withhold absence.
    files.insert(
        RepoPath::new("mod_g/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "ref_target" {
  bucket = random_pet.b.id
}
resource "aws_s3_bucket_public_access_block" "data_ref" {
  bucket = data.aws_s3_bucket.shared.id
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
"#
        .into(),
    );

    let mut units = analyze_iac_workspace(&files, FuelLimits::default(), None);
    fn find_res<'a>(
        units: &'a [fouine_ir::UnitFacts],
        path: &str,
        id: &str,
    ) -> &'a fouine_ir::ResourceNode {
        units
            .iter()
            .find(|u| u.path.as_str() == path)
            .and_then(|u| u.resources.iter().find(|r| r.id == id))
            .unwrap_or_else(|| panic!("missing {id} in {path}"))
    }

    let bucket_a = find_res(&units, "mod_a/main.tf", "aws_s3_bucket.app");
    assert_eq!(
        bucket_a
            .attributes
            .get("has_public_access_block")
            .map(String::as_str),
        Some("true")
    );
    let pab_a = find_res(
        &units,
        "mod_a/main.tf",
        "aws_s3_bucket_public_access_block.app",
    );
    assert!(
        pab_a
            .edges
            .iter()
            .any(|e| e.relation == "protects" && e.target_name == "app"),
        "expected explicit protects edge on companion: {:?}",
        pab_a.edges
    );

    assert_eq!(
        find_res(&units, "mod_b/main.tf", "aws_s3_bucket.app")
            .attributes
            .get("has_public_access_block")
            .map(String::as_str),
        Some("false")
    );
    assert!(
        !find_res(&units, "mod_c/main.tf", "aws_s3_bucket.dyn")
            .attributes
            .contains_key("has_public_access_block")
    );
    assert!(unit_has_boundary(
        &units,
        DiagnosticCode::IncompletePolicyScope
    ));
    for name in ["aws_s3_bucket.one", "aws_s3_bucket.two"] {
        assert!(
            !find_res(&units, "mod_d/main.tf", name)
                .attributes
                .contains_key("has_public_access_block"),
            "ambiguous literal bucket {name} must withhold absence"
        );
    }
    assert!(
        !find_res(&units, "mod_e/main.tf", "aws_s3_bucket.safe_check")
            .attributes
            .contains_key("has_public_access_block"),
        "incomplete module E must withhold absence"
    );

    let bucket_f = find_res(&units, "mod_f/main.tf", "aws_s3_bucket.commented");
    assert_eq!(
        bucket_f
            .attributes
            .get("has_public_access_block")
            .map(String::as_str),
        Some("true"),
        "inline HCL comments must not break companion joins"
    );
    assert_eq!(
        bucket_f
            .attributes
            .get("has_encryption_config")
            .map(String::as_str),
        Some("false"),
        "empty SSE companion without sse_algorithm must not mark encrypted=true"
    );

    let bucket_g = find_res(&units, "mod_g/main.tf", "aws_s3_bucket.ref_target");
    assert!(
        !bucket_g.attributes.contains_key("has_public_access_block"),
        "unquoted HCL references must withhold companion absence"
    );

    // Scoped exclusion/skip on mod_b withholds mod_b while leaving mod_a intact.
    let skip_b = RepoPath::new("mod_b/extra.tf").unwrap();
    fouine_iac::terraform::invalidate_terraform_absence_for_inputs(
        &mut units,
        false,
        &[&skip_b],
        &[],
    );
    assert!(
        !find_res(&units, "mod_b/main.tf", "aws_s3_bucket.app")
            .attributes
            .contains_key("has_public_access_block")
    );
    assert_eq!(
        find_res(&units, "mod_a/main.tf", "aws_s3_bucket.app")
            .attributes
            .get("has_public_access_block")
            .map(String::as_str),
        Some("true")
    );
}

#[test]
fn kustomize_incomplete_overlay_does_not_mask_healthy_sibling_overlay() {
    let pack = default_pack();
    let mut files = DetMap::new();
    let pod_base = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: team\n  labels:\n    app: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n";
    let np_other = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\n  namespace: team\nspec:\n  podSelector:\n    matchLabels:\n      app: other\n";
    let patch = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: team\n  labels:\n    app: web\n    env: prod\n";

    files.insert(
        RepoPath::new("overlays/healthy/base.yaml").unwrap(),
        pod_base.into(),
    );
    files.insert(
        RepoPath::new("overlays/healthy/np.yaml").unwrap(),
        np_other.into(),
    );
    files.insert(
        RepoPath::new("overlays/healthy/patch.yaml").unwrap(),
        patch.into(),
    );
    files.insert(
        RepoPath::new("overlays/healthy/kustomization.yaml").unwrap(),
        "resources:\n- base.yaml\n- np.yaml\npatchesStrategicMerge:\n- patch.yaml\n".into(),
    );

    files.insert(
        RepoPath::new("overlays/broken/base.yaml").unwrap(),
        pod_base.into(),
    );
    files.insert(
        RepoPath::new("overlays/broken/np.yaml").unwrap(),
        np_other.into(),
    );
    files.insert(
        RepoPath::new("overlays/broken/kustomization.yaml").unwrap(),
        "resources:\n- base.yaml\n- np.yaml\npatches:\n- path: missing.yaml\n".into(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    assert!(has_boundary(
        &out.notifications,
        DiagnosticCode::InvalidKustomization
    ));
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014"
                && f.path.as_str().starts_with("overlays/healthy/")),
        "healthy sibling overlay must still report H-K8S-014: {:?}",
        out.findings
    );
    assert!(
        !out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014"
                && f.path.as_str().starts_with("overlays/broken/")),
        "broken overlay must withhold H-K8S-014"
    );
}
