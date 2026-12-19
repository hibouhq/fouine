use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fouine_core::{DetMap, RepoPath};
use fouine_iac::analyze_iac_workspace;
use fouine_rules::{CompiledRulePack, RepoConfig};
use fouine_sarif::ScanNotification;
use fouine_taint::Finding;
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

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct NormalizedFindingSnapshot {
    rule_id: String,
    concern: String,
    severity: String,
    path: String,
    start_line: u32,
    start_column: u32,
    end_line: u32,
    end_column: u32,
    code_flow: Vec<(String, u32)>,
    match_based_id: String,
    suppression: Option<(String, String)>,
    dependencies: Option<(String, Option<String>, Vec<String>)>,
}

fn normalize_findings(findings: &[Finding]) -> Vec<NormalizedFindingSnapshot> {
    let mut out: Vec<NormalizedFindingSnapshot> = findings
        .iter()
        .map(|f| NormalizedFindingSnapshot {
            rule_id: f.rule_id.as_str().to_string(),
            concern: format!("{:?}", f.concern),
            severity: format!("{:?}", f.severity),
            path: f.path.as_str().to_string(),
            start_line: f.region.start_line,
            start_column: f.region.start_column,
            end_line: f.region.end_line,
            end_column: f.region.end_column,
            code_flow: f
                .code_flow
                .iter()
                .map(|s| (s.path.as_str().to_string(), s.region.start_line))
                .collect(),
            match_based_id: f.match_based_id.clone(),
            suppression: f
                .suppression
                .as_ref()
                .map(|s| (s.external.to_string(), s.justification.clone())),
            dependencies: f.dependencies.as_ref().map(|d| {
                (
                    format!("{:?}", d.scope),
                    d.scope_path.clone(),
                    d.files.iter().map(|p| p.as_str().to_string()).collect(),
                )
            }),
        })
        .collect();
    out.sort();
    out
}

#[test]
fn gate8_fact_schema_types_defaults_unknowns_and_edge_cardinality() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:3.20 AS build\nRUN echo hi\nFROM alpine:3.20\nUSER app\n".into(),
    );
    files.insert(
        RepoPath::new("k8s/workload.yaml").unwrap(),
        r#"apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: prod
rules:
- resources: [secrets]
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: api-rb
  namespace: prod
roleRef:
  kind: Role
  name: secret-reader
subjects:
- kind: ServiceAccount
  name: api-sa
---
apiVersion: v1
kind: Pod
metadata:
  name: api
  namespace: prod
  labels:
    app: api
spec:
  serviceAccountName: api-sa
  containers:
  - name: web
    image: app:1
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-other
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: other
"#
        .into(),
    );
    files.insert(
        RepoPath::new("k8s_unknown/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: u\n  namespace: prod\nspec:\n  containers:\n  - name: c\n    image: app:1\n".into(),
    );
    files.insert(
        RepoPath::new("k8s_unknown/broken.yaml").unwrap(),
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nspec: [invalid\n".into(),
    );
    files.insert(
        RepoPath::new("tf_known/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "data" {
  bucket = "gate8-known"
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("tf_unknown/main.tf").unwrap(),
        r#"resource "aws_s3_bucket" "dyn" {
  bucket = "gate8-dyn"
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

    let units = analyze_iac_workspace(&files, fouine_core::FuelLimits::default(), None);
    let node = |path: &str, kind: &str, name: &str| {
        units
            .iter()
            .find(|u| u.path.as_str() == path)
            .and_then(|u| {
                u.resources
                    .iter()
                    .find(|r| r.kind == kind && r.name == name)
            })
            .unwrap_or_else(|| panic!("missing {kind}/{name} in {path}"))
    };

    // Dockerfile defaults & types.
    let build_stage = node("Dockerfile", "DockerStage", "build");
    assert_eq!(
        build_stage
            .attributes
            .get("is_final_stage")
            .map(String::as_str),
        Some("false")
    );
    let final_stage = node("Dockerfile", "DockerStage", "stage_1");
    assert_eq!(
        final_stage
            .attributes
            .get("is_final_stage")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        final_stage.attributes.get("user").map(String::as_str),
        Some("app")
    );

    // K8s edge cardinality & boolean defaults vs unknown.
    let pod = node("k8s/workload.yaml", "Pod", "api");
    assert_eq!(
        pod.attributes.get("has_network_policy").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        pod.attributes
            .get("missing_network_policy")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        pod.edges
            .iter()
            .filter(|e| e.relation == "uses_service_account")
            .count(),
        1
    );
    let rb = node("k8s/workload.yaml", "RoleBinding", "api-rb");
    assert_eq!(
        rb.edges
            .iter()
            .filter(|e| e.relation == "binds_subject")
            .count(),
        1
    );
    assert_eq!(
        rb.edges.iter().filter(|e| e.relation == "role_ref").count(),
        1
    );
    let unknown_pod = node("k8s_unknown/pod.yaml", "Pod", "u");
    assert!(!unknown_pod.attributes.contains_key("has_network_policy"));

    // Terraform companion defaults, edge cardinality & dynamic unknown.
    let known_bucket = node("tf_known/main.tf", "aws_s3_bucket", "data");
    assert_eq!(
        known_bucket
            .attributes
            .get("has_public_access_block")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        known_bucket
            .attributes
            .get("has_encryption_config")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        known_bucket
            .attributes
            .get("has_versioning")
            .map(String::as_str),
        Some("false")
    );
    let known_pab = node(
        "tf_known/main.tf",
        "aws_s3_bucket_public_access_block",
        "data",
    );
    assert_eq!(
        known_pab
            .edges
            .iter()
            .filter(|e| e.relation == "protects")
            .count(),
        1
    );
    let unknown_bucket = node("tf_unknown/main.tf", "aws_s3_bucket", "dyn");
    assert!(
        !unknown_bucket
            .attributes
            .contains_key("has_public_access_block")
    );
}

#[test]
fn gate8_normalized_findings_spans_traces_fingerprints_and_suppressions_compat() {
    let dir = TempDir::new("gate8-compat");
    let repo_dir = dir.path().join("repo");
    let cache_dir = dir.path().join(".cache");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::create_dir_all(repo_dir.join("infra")).unwrap();

    fs::write(
        repo_dir.join("src/main.go"),
        r#"package main
import (
  "crypto/tls"
  "net/http"
  "os/exec"
)
// #nosec H-GO-008 -- approved internal test TLS config
var cfg = &tls.Config{InsecureSkipVerify: true}
func h(w http.ResponseWriter, r *http.Request) {
  cmd := r.URL.Query().Get("c")
  exec.Command("sh", "-c", cmd).Run()
}
"#,
    )
    .unwrap();
    fs::write(
        repo_dir.join("infra/main.tf"),
        "resource \"aws_ebs_volume\" \"v\" {\n  encrypted = false\n}\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join(".env"),
        "TOKEN=hibou_pat_1234567890abcdef1234567890abcdef\n",
    )
    .unwrap();

    let cfg_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: Config
ignore:
  - id: H-TF-006
    reason: "temporary migration exception"
    paths: ["infra/**"]
    expires: "2027-06-01"
    reviewer: "alice@example.com"
    importedFrom: "legacy-checkov.yaml"
"#;
    let repo_cfg = RepoConfig::parse_yaml(cfg_yaml).unwrap();

    let pack_embedded = CompiledRulePack::embedded_default();
    let pack_bytes = pack_embedded.to_bytes().unwrap();
    assert!(CompiledRulePack::from_bytes_for_engine(&pack_bytes, "0.3.0").is_err());
    let pack_roundtrip = CompiledRulePack::from_bytes_for_engine(&pack_bytes, "0.4.0").unwrap();

    let mk_cfg = |ver: &str, use_cache: bool| ScanConfig {
        engine_version: ver.into(),
        cache_dir: use_cache.then(|| cache_dir.clone()),
        ignores: repo_cfg.ignore.clone(),
        reference_date: Some("2026-12-19".into()),
        ..Default::default()
    };

    let cold = scan_directory(&repo_dir, &pack_embedded, &mk_cfg("0.2.0", true)).unwrap();
    let warm = scan_directory(&repo_dir, &pack_embedded, &mk_cfg("0.2.0", true)).unwrap();
    let rt_030 = scan_directory(&repo_dir, &pack_roundtrip, &mk_cfg("0.3.0", false)).unwrap();
    let cand_040 = scan_directory(&repo_dir, &pack_roundtrip, &mk_cfg("0.4.0", false)).unwrap();

    assert!(!cold.findings.is_empty());
    let baseline = normalize_findings(&cold.findings);
    assert_eq!(baseline, normalize_findings(&warm.findings));
    assert_eq!(baseline, normalize_findings(&rt_030.findings));
    assert_eq!(baseline, normalize_findings(&cand_040.findings));
    assert!(
        cold.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-GO-008" && f.suppression.is_some())
    );
    assert!(
        cold.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-TF-006" && f.suppression.is_some())
    );
    assert!(
        cold.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-GO-002" && !f.code_flow.is_empty())
    );
}

#[test]
fn gate8_imported_ignore_governance_blocks_unreviewed_expired_unmapped_and_ambiguous_entries() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("src/tls.go").unwrap(),
        "package p\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n".into(),
    );
    files.insert(
        RepoPath::new("infra/ebs.tf").unwrap(),
        "resource \"aws_ebs_volume\" \"v\" {\n  encrypted = false\n}\n".into(),
    );
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:latest\nUSER root\n".into(),
    );
    files.insert(
        RepoPath::new("src/eval.ts").unwrap(),
        "export function f(x: string) { return eval(x); }\n".into(),
    );

    let cfg_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: Config
ignore:
  - id: H-GO-008
    reason: "reviewed exception"
    paths: ["src/tls.go"]
    expires: "2027-06-01"
    reviewer: "sec-team@example.com"
    importedFrom: "legacy-gosec.json"
  - id: H-TF-006
    reason: "missing reviewer and catch-all path"
    paths: ["**"]
    importedFrom: "legacy-checkov.yaml"
  - id: H-DOCKER-002
    reason: "expired exception"
    paths: ["Dockerfile"]
    expires: "2026-01-01"
  - id: H-FAKE-999
    reason: "unmapped rule"
    paths: ["**"]
  - id: H-TS-009
    reason: "ambiguous first"
    paths: ["src/**"]
  - id: H-TS-009
    reason: "ambiguous second"
    paths: ["src/eval.ts"]
"#;
    let repo_cfg = RepoConfig::parse_yaml(cfg_yaml).unwrap();
    let pack = CompiledRulePack::embedded_default();
    let out = scan_workspace_in_memory(
        &files,
        &pack,
        &ScanConfig {
            ignores: repo_cfg.ignore,
            reference_date: Some("2026-12-19".into()),
            ..Default::default()
        },
    );

    let sup_for = |id: &str| {
        out.findings
            .iter()
            .find(|f| f.rule_id.as_str() == id)
            .unwrap_or_else(|| panic!("missing finding {id} in {:?}", out.findings))
            .suppression
            .is_some()
    };
    assert!(
        sup_for("H-GO-008"),
        "reviewed imported ignore must suppress"
    );
    assert!(
        !sup_for("H-TF-006"),
        "incomplete imported ignore must NOT suppress"
    );
    assert!(!sup_for("H-DOCKER-002"), "expired ignore must NOT suppress");
    assert!(!sup_for("H-TS-009"), "ambiguous ignores must NOT suppress");

    for expected_id in [
        "fouine.info.ignore_unreviewed",
        "fouine.info.ignore_expired",
        "fouine.info.ignore_unmapped",
        "fouine.info.ignore_ambiguous",
    ] {
        assert!(
            out.notifications.iter().any(|n| match n {
                ScanNotification::Info { descriptor_id, .. } => descriptor_id == expected_id,
                _ => false,
            }),
            "expected info notice {expected_id} in {:?}",
            out.notifications
        );
    }
}
