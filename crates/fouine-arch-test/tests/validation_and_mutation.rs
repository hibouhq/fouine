use fouine_bench::{HoldoutCase, HoldoutLabel, HoldoutOutcome, evaluate_holdout_suite};
use fouine_core::{DetMap, FuelLimits, RepoPath};
use fouine_iac::{analyze_iac_workspace, analyze_terraform_plan_json};
use fouine_rules::CompiledRulePack;
use fouine_worker::{ScanConfig, scan_workspace_in_memory};

fn rp(s: &str) -> RepoPath {
    RepoPath::new(s).unwrap()
}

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

#[test]
fn terraform_modules_aliases_outputs_instance_keys_s3_controls_and_sg_attachments() {
    let mut files = DetMap::new();
    files.insert(
        rp("modules/net/main.tf"),
        r#"variable "cidr" {
  default = "10.0.0.0/16"
}
output "vpc_cidr" {
  value = "10.1.0.0/16"
}
"#
        .into(),
    );
    files.insert(
        rp("root/main.tf"),
        r#"module "net" {
  source = "../modules/net"
  cidr = "10.1.0.0/16"
}
resource "aws_s3_bucket" "data" {
  provider = aws.west
  bucket = "acme-data"
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id
  block_public_acls = true
  block_public_policy = false
  ignore_public_acls = true
  restrict_public_buckets = true
}
resource "aws_security_group" "web" {
  name = "web"
}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_s3_bucket" "iter_bucket" {
  for_each = toset(["a", "b"])
  bucket = "acme-iter"
}
resource "aws_vpc_security_group_ingress_rule" "from_mod" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4 = module.net.vpc_cidr
}
"#
        .into(),
    );
    // Sibling module with same SG name must not inherit root's open SG attachment.
    files.insert(
        rp("other/main.tf"),
        r#"resource "aws_security_group" "web" {
  name = "web"
}
"#
        .into(),
    );

    let units = analyze_iac_workspace(&files, FuelLimits::default(), None);
    let bucket = find_res(&units, "root/main.tf", "aws_s3_bucket.data");
    assert_eq!(bucket.attributes["provider_alias"], "aws.west");
    assert_eq!(bucket.attributes["instance_mode"], "single");
    assert_eq!(bucket.attributes["s3_block_public_acls"], "true");
    assert_eq!(bucket.attributes["s3_block_public_policy"], "false");
    assert_eq!(bucket.attributes["s3_ignore_public_acls"], "true");
    assert_eq!(bucket.attributes["s3_restrict_public_buckets"], "true");
    assert_eq!(bucket.attributes["has_public_access_block"], "false");

    let iter_b = find_res(&units, "root/main.tf", "aws_s3_bucket.iter_bucket");
    assert_eq!(iter_b.attributes["instance_mode"], "for_each");
    assert!(!iter_b.attributes.contains_key("has_public_access_block"));

    let sg_root = find_res(&units, "root/main.tf", "aws_security_group.web");
    assert_eq!(sg_root.attributes["has_open_sg_attachment"], "true");
    let rule_ssh = find_res(
        &units,
        "root/main.tf",
        "aws_vpc_security_group_ingress_rule.ssh",
    );
    assert!(
        rule_ssh
            .edges
            .iter()
            .any(|e| e.relation == "attaches_to_sg" && e.target_name == "web")
    );
    let rule_mod = find_res(
        &units,
        "root/main.tf",
        "aws_vpc_security_group_ingress_rule.from_mod",
    );
    assert_eq!(rule_mod.attributes["effective_cidr"], "10.1.0.0/16");

    let sg_other = find_res(&units, "other/main.tf", "aws_security_group.web");
    assert!(!sg_other.attributes.contains_key("has_open_sg_attachment"));
}

#[test]
fn terraform_plan_json_redacts_sensitive_preserves_unknowns_across_aws_azure_gcp() {
    let secret = "tfplan_super_secret_pw_99123";
    let plan = format!(
        r#"{{
  "format_version": "1.2",
  "planned_values": {{
    "root_module": {{
      "resources": [
        {{
          "address": "aws_db_instance.main",
          "type": "aws_db_instance",
          "name": "main",
          "provider_name": "registry.terraform.io/hashicorp/aws",
          "values": {{
            "password": "{secret}",
            "storage_encrypted": false
          }}
        }},
        {{
          "address": "azurerm_storage_account.sa",
          "type": "azurerm_storage_account",
          "name": "sa",
          "provider_name": "registry.terraform.io/hashicorp/azurerm",
          "values": {{
            "min_tls_version": "TLS1_0"
          }}
        }}
      ],
      "child_modules": [
        {{
          "resources": [
            {{
              "address": "module.gcp.google_storage_bucket.b",
              "type": "google_storage_bucket",
              "name": "b",
              "provider_name": "registry.terraform.io/hashicorp/google",
              "values": {{
                "name": "demo"
              }}
            }}
          ]
        }}
      ]
    }}
  }},
  "resource_changes": [
    {{
      "address": "aws_db_instance.main",
      "change": {{
        "after_sensitive": {{ "password": true }},
        "after_unknown": {{ "arn": true }}
      }}
    }}
  ]
}}"#
    );

    let unit = analyze_terraform_plan_json(&rp("plan.json"), &plan, FuelLimits::default());
    let serialized = serde_json::to_string(&unit).unwrap();
    assert!(!serialized.contains(secret), "sensitive plan value leaked");

    let db = unit
        .resources
        .iter()
        .find(|r| r.id == "aws_db_instance.main")
        .unwrap();
    assert_eq!(db.attributes["source_kind"], "terraform_plan_json");
    assert_eq!(db.attributes["sensitive_redacted"], "true");
    assert_eq!(db.attributes["unknown_attributes"], "arn");
    assert!(!db.attributes.contains_key("password"));
    assert!(!db.attributes.contains_key("arn"));
    assert_eq!(db.attributes["storage_encrypted"], "false");

    assert!(
        unit.resources
            .iter()
            .any(|r| r.kind == "azurerm_storage_account")
    );
    assert!(
        unit.resources
            .iter()
            .any(|r| r.kind == "google_storage_bucket")
    );

    // Root-level after_sensitive: true and array-nested after_sensitive must never leak secrets.
    let nested_secret = "SUPER_SECRET_ARRAY_VAL_99";
    let root_secret = "SUPER_SECRET_ROOT_VAL_88";
    let plan_nested = format!(
        r#"{{
  "format_version": "1.2",
  "planned_values": {{
    "root_module": {{
      "resources": [
        {{
          "address": "aws_ecs_task.app",
          "type": "aws_ecs_task",
          "name": "app",
          "values": {{ "env": [{{ "name": "TOKEN", "value": "{nested_secret}" }}] }}
        }},
        {{
          "address": "aws_secretsmanager_secret_version.all",
          "type": "aws_secretsmanager_secret_version",
          "name": "all",
          "values": {{ "secret_string": "{root_secret}" }}
        }}
      ]
    }}
  }},
  "resource_changes": [
    {{
      "address": "aws_ecs_task.app",
      "change": {{
        "after_sensitive": {{ "env": [{{ "value": true }}] }},
        "after_unknown": {{}}
      }}
    }},
    {{
      "address": "aws_secretsmanager_secret_version.all",
      "change": {{
        "after_sensitive": true,
        "after_unknown": {{}}
      }}
    }}
  ]
}}"#
    );
    let unit2 = analyze_terraform_plan_json(&rp("plan2.json"), &plan_nested, FuelLimits::default());
    let serialized2 = serde_json::to_string(&unit2).unwrap();
    assert!(!serialized2.contains(nested_secret));
    assert!(!serialized2.contains(root_secret));
}

#[test]
fn mutation_invariance_and_single_setting_flip_across_jobs_and_names() {
    let pack = CompiledRulePack::embedded_default();

    let make_files = |name: &str, priv_flag: bool| {
        let mut files = DetMap::new();
        files.insert(
            rp("k8s/pod.yaml"),
            format!(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\n  namespace: prod\nspec:\n  containers:\n  - name: web\n    image: app:1.0\n    securityContext:\n      privileged: {priv_flag}\n"
            ),
        );
        files
    };

    let bad = make_files("api", true);
    let renamed = make_files("api-renamed", true);
    let fixed = make_files("api", false);

    let cfg_j1 = ScanConfig {
        budget: fouine_scheduler::ResourceBudget {
            jobs: 1,
            max_memory_bytes: None,
        },
        ..Default::default()
    };
    let cfg_j4 = ScanConfig {
        budget: fouine_scheduler::ResourceBudget {
            jobs: 4,
            max_memory_bytes: None,
        },
        ..Default::default()
    };

    let out_j1 = scan_workspace_in_memory(&bad, &pack, &cfg_j1);
    let out_j4 = scan_workspace_in_memory(&bad, &pack, &cfg_j4);
    assert_eq!(out_j1.findings, out_j4.findings);
    assert!(
        out_j1
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );

    // Renaming the workload must preserve the H-K8S-001 finding.
    let out_ren = scan_workspace_in_memory(&renamed, &pack, &cfg_j1);
    assert!(
        out_ren
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );

    // Flipping privileged=true -> false removes H-K8S-001 cleanly.
    let out_fixed = scan_workspace_in_memory(&fixed, &pack, &cfg_j1);
    assert!(
        !out_fixed
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );
}

#[test]
fn holdout_scorecard_counts_skipped_positives_fp_per_1k_and_wilson_ci() {
    let cases = vec![
        (
            HoldoutCase {
                family: "k8s".into(),
                target: "a".into(),
                rule_id: "H-K8S-001".into(),
                label: HoldoutLabel::Positive,
                critical: true,
            },
            HoldoutOutcome {
                detected: true,
                skipped_or_timed_out: false,
                duplicate_count: 1,
            },
        ),
        (
            HoldoutCase {
                family: "k8s".into(),
                target: "b".into(),
                rule_id: "H-K8S-001".into(),
                label: HoldoutLabel::Positive,
                critical: true,
            },
            // Skipped positive must still count as FN and critical miss!
            HoldoutOutcome {
                detected: false,
                skipped_or_timed_out: true,
                duplicate_count: 0,
            },
        ),
        (
            HoldoutCase {
                family: "k8s".into(),
                target: "c".into(),
                rule_id: "H-K8S-001".into(),
                label: HoldoutLabel::Safe,
                critical: false,
            },
            HoldoutOutcome {
                detected: true,
                skipped_or_timed_out: false,
                duplicate_count: 0,
            },
        ),
        (
            HoldoutCase {
                family: "k8s".into(),
                target: "d".into(),
                rule_id: "H-K8S-001".into(),
                label: HoldoutLabel::Safe,
                critical: false,
            },
            HoldoutOutcome {
                detected: false,
                skipped_or_timed_out: false,
                duplicate_count: 0,
            },
        ),
        (
            HoldoutCase {
                family: "k8s".into(),
                target: "e".into(),
                rule_id: "H-K8S-001".into(),
                label: HoldoutLabel::Unknown,
                critical: false,
            },
            HoldoutOutcome {
                detected: false,
                skipped_or_timed_out: false,
                duplicate_count: 0,
            },
        ),
    ];

    let card = evaluate_holdout_suite(&cases);
    let o = &card.overall;
    assert_eq!(o.true_positives, 1);
    assert_eq!(o.false_negatives, 1);
    assert_eq!(o.false_positives, 1);
    assert_eq!(o.true_negatives, 1);
    assert_eq!(o.critical_misses, 1);
    assert_eq!(o.skipped_or_timed_out, 1);
    assert_eq!(o.unknowns, 1);
    assert_eq!(o.duplicates, 1);
    assert!((o.recall - 0.5).abs() < 1e-9);
    assert!((o.precision - 0.5).abs() < 1e-9);
    assert!((o.fp_per_1000_safe - 500.0).abs() < 1e-9);
    assert!(o.recall_ci_95.low > 0.0 && o.recall_ci_95.high < 1.0);
}

#[test]
fn isolated_workspace_positive_safe_and_unknown_variants() {
    let pack = CompiledRulePack::embedded_default();
    let cfg = ScanConfig::default();

    let run = |entries: &[(&str, &str)]| {
        let mut files = DetMap::new();
        for (p, s) in entries {
            files.insert(RepoPath::new(*p).unwrap(), (*s).to_string());
        }
        scan_workspace_in_memory(&files, &pack, &cfg)
    };

    // 1. Dockerfile: positive (root), safe (non-root 1000), unknown (unresolved ARG USER).
    let d_pos = run(&[("Dockerfile", "FROM alpine:3.19\nUSER root\n")]);
    assert!(
        d_pos
            .findings
            .iter()
            .any(|f| f.path.as_str() == "Dockerfile" && f.rule_id.as_str() == "H-DOCKER-001")
    );
    let d_safe = run(&[("Dockerfile", "FROM alpine:3.19\nUSER 1000\n")]);
    assert!(
        !d_safe
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-DOCKER-001")
    );
    let d_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new("Dockerfile").unwrap(),
            "FROM alpine:3.19\nUSER $APP_USER\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert!(
        d_unk[0]
            .resources
            .iter()
            .any(|r| r.attributes.get("user_known").map(String::as_str) == Some("false"))
    );

    // 2. K8s NetworkPolicy: positive (missing), safe (matching policy), unknown (invalid companion YAML).
    let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  labels:\n    app: web\nspec:\n  containers:\n    - name: c\n      image: nginx:1.25\n";
    let netpol = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: allow-web\nspec:\n  podSelector:\n    matchLabels:\n      app: web\n  policyTypes: [Ingress, Egress]\n  ingress: [{}]\n  egress: [{}]\n";
    let k_pos = run(&[("k8s/pod.yaml", pod)]);
    assert!(k_pos.units.iter().flat_map(|u| &u.resources).any(|r| {
        r.kind == "Pod"
            && r.attributes
                .get("has_ingress_network_policy")
                .map(String::as_str)
                == Some("false")
    }));
    let k_safe = run(&[("k8s/pod.yaml", pod), ("k8s/netpol.yaml", netpol)]);
    assert!(k_safe.units.iter().flat_map(|u| &u.resources).any(|r| {
        r.kind == "Pod"
            && r.attributes
                .get("has_ingress_network_policy")
                .map(String::as_str)
                == Some("true")
    }));
    let k_unk = run(&[
        ("k8s/pod.yaml", pod),
        ("k8s/broken.yaml", "apiVersion: v1\nkind: [unclosed\n"),
    ]);
    assert!(
        k_unk.units.iter().any(|u| !u.boundary_notices.is_empty()),
        "invalid companion YAML must surface boundary notice"
    );

    // 3. Helm: positive (privileged: true), safe (privileged: false), unknown (missing value).
    let chart = "apiVersion: v2\nname: demo\nversion: 1.0.0\n";
    let tpl = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext:\n        privileged: {{ .Values.privileged }}\n";
    let h_pos = run(&[
        ("chart/Chart.yaml", chart),
        ("chart/values.yaml", "privileged: true\n"),
        ("chart/templates/pod.yaml", tpl),
    ]);
    assert!(h_pos.findings.iter().any(
        |f| f.rule_id.as_str() == "H-K8S-001" && f.path.as_str() == "chart/templates/pod.yaml"
    ));
    let h_safe = run(&[
        ("chart/Chart.yaml", chart),
        ("chart/values.yaml", "privileged: false\n"),
        ("chart/templates/pod.yaml", tpl),
    ]);
    assert!(
        !h_safe
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );
    let h_unk = run(&[
        ("chart/Chart.yaml", chart),
        ("chart/values.yaml", "other: 1\n"),
        ("chart/templates/pod.yaml", tpl),
    ]);
    assert!(
        !h_unk
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );

    // 4. Kustomize: positive (privileged patch), safe (non-privileged), unknown (invalid kustomization).
    let kz_base = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: nginx:1.25\n          securityContext:\n            privileged: true\n";
    let kz_safe_base = kz_base.replace("privileged: true", "privileged: false");
    let kz_pos = run(&[
        ("kz/kustomization.yaml", "resources:\n  - deploy.yaml\n"),
        ("kz/deploy.yaml", kz_base),
    ]);
    assert!(
        kz_pos
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );
    let kz_safe = run(&[
        ("kz/kustomization.yaml", "resources:\n  - deploy.yaml\n"),
        ("kz/deploy.yaml", &kz_safe_base),
    ]);
    assert!(
        !kz_safe
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001")
    );
    let kz_unk = run(&[
        ("kz/kustomization.yaml", "resources: [unclosed\n"),
        ("kz/deploy.yaml", &kz_safe_base),
    ]);
    assert!(kz_unk.units.iter().any(|u| !u.boundary_notices.is_empty()));

    // 5. Terraform HCL: positive (0.0.0.0/0), safe (10.0.0.0/8), unknown (var without default).
    let tf_pos = run(&[(
        "tf/main.tf",
        "resource \"aws_security_group_rule\" \"open\" {\n  type = \"ingress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
    )]);
    assert!(
        tf_pos
            .findings
            .iter()
            .any(|f| f.path.as_str() == "tf/main.tf")
    );
    let tf_safe = run(&[(
        "tf/main.tf",
        "resource \"aws_security_group_rule\" \"priv\" {\n  type = \"ingress\"\n  cidr_blocks = [\"10.0.0.0/8\"]\n}\n",
    )]);
    assert!(
        !tf_safe
            .findings
            .iter()
            .any(|f| f.path.as_str() == "tf/main.tf" && f.rule_id.as_str().starts_with("H-TF-"))
    );
    let tf_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new("tf/main.tf").unwrap(),
            "variable \"cidr\" {}\nresource \"aws_security_group_rule\" \"dyn\" {\n  cidr_blocks = [var.cidr]\n}\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert!(
        tf_unk
            .iter()
            .flat_map(|u| &u.resources)
            .any(|r| r.name == "dyn")
    );

    // 6. Terraform Plan JSON: positive, safe, unknown (`after_unknown: true`).
    let plan_pos = analyze_terraform_plan_json(
        &RepoPath::new("plan.json").unwrap(),
        r#"{"format_version":"1.2","planned_values":{"root_module":{"resources":[{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","name":"b","values":{"acl":"public-read"}}]}},"resource_changes":[]}"#,
        FuelLimits::default(),
    );
    assert_eq!(plan_pos.resources[0].attributes["acl"], "public-read");
    let plan_safe = analyze_terraform_plan_json(
        &RepoPath::new("plan.json").unwrap(),
        r#"{"format_version":"1.2","planned_values":{"root_module":{"resources":[{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","name":"b","values":{"acl":"private"}}]}},"resource_changes":[]}"#,
        FuelLimits::default(),
    );
    assert_eq!(plan_safe.resources[0].attributes["acl"], "private");
    let plan_unk = analyze_terraform_plan_json(
        &RepoPath::new("plan.json").unwrap(),
        r#"{"format_version":"1.2","planned_values":{"root_module":{"resources":[{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","name":"b","values":{}}]}},"resource_changes":[{"address":"aws_s3_bucket.b","change":{"after_unknown":{"acl":true},"after_sensitive":{}}}]}"#,
        FuelLimits::default(),
    );
    assert!(
        plan_unk.resources[0]
            .attributes
            .get("unknown_attributes")
            .is_some_and(|u| u.contains("acl"))
    );

    // 7. CloudFormation: positive (active condition), safe (inactive condition), unknown (no default).
    let cfn_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new("cfn.yaml").unwrap(),
            "AWSTemplateFormatVersion: \"2010-09-09\"\nParameters:\n  Env:\n    Type: String\nResources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref Env\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert!(
        cfn_unk[0].resources[0]
            .attributes
            .get("unknown_attributes")
            .is_some_and(|u| u.contains("Env"))
    );

    // 8. Azure ARM: unknown bracket expression preserved.
    let arm_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new("arm.json").unwrap(),
            r#"{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[{"type":"Microsoft.Storage/storageAccounts","name":"[uniqueString(resourceGroup().id)]","properties":{}}]}"#.to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert_eq!(
        arm_unk[0].resources[0]
            .attributes
            .get("has_arm_expression")
            .map(String::as_str),
        Some("true")
    );

    // 9. GitHub Actions: positive (untrusted trigger + write-all), safe (read), unknown (remote workflow).
    let gha_pos = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".github/workflows/ci.yml").unwrap(),
            "on:\n  pull_request_target:\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert_eq!(
        gha_pos[0]
            .resources
            .iter()
            .find(|r| r.name == "b")
            .unwrap()
            .attributes["write_all_permissions"],
        "true"
    );
    let gha_safe = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".github/workflows/ci.yml").unwrap(),
            "on:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    let gha_safe_job = gha_safe[0]
        .resources
        .iter()
        .find(|r| r.name == "b")
        .unwrap();
    assert_eq!(gha_safe_job.attributes["untrusted_trigger"], "false");
    assert_eq!(gha_safe_job.attributes["write_all_permissions"], "false");
    let gha_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".github/workflows/ci.yml").unwrap(),
            "on: push\njobs:\n  r:\n    uses: ext/repo/.github/workflows/d.yml@main\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert!(!gha_unk[0].boundary_notices.is_empty());

    // 10. GitLab CI: positive (only:), safe (no deprecated keys), unknown (remote include).
    let gl_pos = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".gitlab-ci.yml").unwrap(),
            "build:\n  stage: build\n  only: [main]\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert_eq!(
        gl_pos[0]
            .resources
            .iter()
            .find(|r| r.name == "build")
            .unwrap()
            .attributes["deprecated_syntax"],
        "true"
    );
    let gl_safe = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".gitlab-ci.yml").unwrap(),
            "build:\n  stage: build\n  rules:\n    - if: $CI_COMMIT_BRANCH\n".to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert_eq!(
        gl_safe[0]
            .resources
            .iter()
            .find(|r| r.name == "build")
            .unwrap()
            .attributes["deprecated_syntax"],
        "false"
    );
    let gl_unk = analyze_iac_workspace(
        &DetMap::from([(
            RepoPath::new(".gitlab-ci.yml").unwrap(),
            "include:\n  - remote: https://example.com/ci.yml\nbuild:\n  stage: build\n"
                .to_string(),
        )]),
        FuelLimits::default(),
        None,
    );
    assert!(!gl_unk[0].boundary_notices.is_empty());
}

#[test]
fn clean_room_holdout_v1_scores_100_percent_precision_and_recall() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.join("../..");
    let holdout_dir = root.join("bench/holdouts/clean-room-v1");
    let corpus_dir = holdout_dir.join("corpus");
    let cases_json = std::fs::read_to_string(holdout_dir.join("cases.json")).unwrap();
    let cases: Vec<serde_json::Value> = serde_json::from_str(&cases_json).unwrap();

    let pack = CompiledRulePack::embedded_default();
    let out = fouine_worker::scan_targets(&corpus_dir, &[], &pack, &ScanConfig::default())
        .expect("holdout corpus scan succeeds");
    let mut hit_counts: DetMap<(String, String), usize> = DetMap::new();
    for f in &out.findings {
        *hit_counts
            .entry((f.path.as_str().to_string(), f.rule_id.as_str().to_string()))
            .or_insert(0) += 1;
    }

    let digest = "b".repeat(64);
    let suite_val = serde_json::json!({
        "corpus": {
            "corpus_id": "clean-room-v1",
            "license": "Apache-2.0",
            "source_revision": "in-repo-clean-room-v1",
            "archive_sha256": digest,
            "clean_room_or_redacted_secrets": true
        },
        "label_reviewer": "hibou-clean-room",
        "approvals": [{
            "tool": "fouine",
            "version": "in-tree",
            "binary_sha256": digest,
            "engine_license": "Apache-2.0",
            "checks_or_rules_license": "Apache-2.0",
            "corpus_license": "Apache-2.0",
            "reviewer": "hibou-clean-room",
            "permitted_channels": ["internal-ci"]
        }],
        "cases": cases
    });
    let suite: fouine_bench::holdout::FrozenSuite = serde_json::from_value(suite_val).unwrap();
    let rows: Vec<serde_json::Value> = cases
        .iter()
        .map(|c| {
            let target = c["target"].as_str().unwrap().to_string();
            let rule_id = c["rule_id"].as_str().unwrap().to_string();
            let count = hit_counts
                .get(&(target.clone(), rule_id.clone()))
                .copied()
                .unwrap_or(0);
            serde_json::json!([
                target,
                rule_id,
                {
                    "detected": count > 0,
                    "skipped_or_timed_out": false,
                    "duplicate_count": count.saturating_sub(1)
                }
            ])
        })
        .collect();
    let obs: fouine_bench::holdout::Observations = serde_json::from_value(serde_json::json!({
        "tool": "fouine",
        "binary_sha256": digest,
        "labels_sha256": digest,
        "archive_sha256": digest,
        "rows": rows
    }))
    .unwrap();

    let scorecard = suite.score(obs, &digest).expect("scorecard succeeds");
    assert_eq!(
        scorecard.overall.false_negatives, 0,
        "holdout false negatives: {scorecard:?}\nfindings: {:?}",
        out.findings
    );
    assert_eq!(
        scorecard.overall.false_positives, 0,
        "holdout false positives: {scorecard:?}\nfindings: {:?}",
        out.findings
    );
    assert_eq!(scorecard.overall.critical_misses, 0);
    assert!((scorecard.overall.recall - 1.0).abs() < 1e-9);
    assert!((scorecard.overall.precision - 1.0).abs() < 1e-9);
}
