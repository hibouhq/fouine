#![forbid(unsafe_code)]

use fouine_core::{DetMap, DiagnosticCode, FuelLimits, RepoPath, RuleId};
use fouine_iac::{
    analyze_arm_template, analyze_bicep, analyze_cloudformation, analyze_github_actions,
    analyze_gitlab_ci, analyze_iac_workspace, detect_yaml_ambiguities, looks_like_arm_template,
    looks_like_cloudformation, looks_like_openapi,
};
use fouine_rules::{
    CompiledRulePack, RegoPolicyConfig, RegoPolicyRule, evaluate_optional_rego,
    reject_backtracking_regex,
};
use fouine_taint::{Concern, FindingSeverity};
use fouine_worker::{ScanConfig, scan_workspace_in_memory};

#[test]
fn cloudformation_sam_arm_and_bicep_analysis() {
    let mut files = DetMap::new();
    let root_path = RepoPath::new("infra/root.yaml").unwrap();
    let nested_path = RepoPath::new("infra/nested.yaml").unwrap();
    let root_src = r#"
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  EnvName:
    Type: String
    Default: prod
  BucketRegion:
    Type: String
Conditions:
  IsProd: !Equals [!Ref EnvName, prod]
Resources:
  AppBucket:
    Type: AWS::S3::Bucket
    Condition: IsProd
    Properties:
      BucketName: !Sub "acme-${EnvName}-logs"
      Tags:
        - !Ref BucketRegion
  LocalSubStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./nested.yaml
  RemoteSubStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: s3://external-bucket/template.yaml
"#;
    let nested_src = r#"
AWSTemplateFormatVersion: "2010-09-09"
Transform: AWS::Serverless-2016-10-31
Resources:
  ApiFn:
    Type: AWS::Serverless::Function
    Properties:
      Handler: index.handler
"#;
    assert!(looks_like_cloudformation(root_src));
    assert!(!looks_like_cloudformation(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"
    ));

    files.insert(root_path.clone(), root_src.into());
    files.insert(nested_path.clone(), nested_src.into());

    let unit = analyze_cloudformation(&root_path, root_src, &files, FuelLimits::default());
    let bucket = unit
        .resources
        .iter()
        .find(|r| r.name == "AppBucket")
        .expect("AppBucket");
    assert_eq!(
        bucket.attributes.get("source_kind").map(String::as_str),
        Some("cloudformation")
    );
    assert_eq!(
        bucket
            .attributes
            .get("condition_active")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        bucket.attributes.get("BucketName").map(String::as_str),
        Some("acme-prod-logs")
    );
    assert!(
        bucket
            .attributes
            .get("unknown_attributes")
            .is_some_and(|u| u.contains("BucketRegion")),
        "expected unresolved parameter BucketRegion to stay unknown: {:?}",
        bucket.attributes
    );

    let local_stack = unit
        .resources
        .iter()
        .find(|r| r.name == "LocalSubStack")
        .expect("LocalSubStack");
    assert!(
        local_stack
            .edges
            .iter()
            .any(|e| e.relation == "nests_stack" && e.target_name == "infra/nested.yaml")
    );
    assert!(unit.boundary_notices.iter().any(|(code, msg)| code
        == DiagnosticCode::ExternalModuleUnresolved.as_str()
        && msg.contains("s3://external-bucket/template.yaml")));

    let sam_unit = analyze_cloudformation(&nested_path, nested_src, &files, FuelLimits::default());
    let api_fn = sam_unit
        .resources
        .iter()
        .find(|r| r.name == "ApiFn")
        .expect("ApiFn");
    assert_eq!(
        api_fn.attributes.get("source_kind").map(String::as_str),
        Some("sam")
    );

    // ARM template with literal default and unresolved bracket expression.
    let arm_path = RepoPath::new("infra/storage.json").unwrap();
    let arm_src = r#"{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "parameters": {
    "tier": { "defaultValue": "Standard_LRS" }
  },
  "resources": [{
    "type": "Microsoft.Storage/storageAccounts",
    "apiVersion": "2023-01-01",
    "name": "[concat('acct', uniqueString(resourceGroup().id))]",
    "properties": {
      "skuName": "[parameters('tier')]",
      "supportsHttpsTrafficOnly": false
    }
  }]
}"#;
    assert!(looks_like_arm_template(arm_src));
    let arm_unit = analyze_arm_template(&arm_path, arm_src, FuelLimits::default());
    let sa = &arm_unit.resources[0];
    assert_eq!(
        sa.attributes.get("source_kind").map(String::as_str),
        Some("arm")
    );
    assert_eq!(
        sa.attributes.get("skuName").map(String::as_str),
        Some("Standard_LRS")
    );
    assert_eq!(
        sa.attributes.get("has_arm_expression").map(String::as_str),
        Some("true")
    );
    assert!(
        sa.attributes
            .get("unknown_attributes")
            .is_some_and(|u| u.contains("concat")),
        "expected unresolved ARM concat expression to stay unknown"
    );

    // Bicep exact source span mapping.
    let bicep_path = RepoPath::new("infra/main.bicep").unwrap();
    let bicep_src = "\
param location string = 'westeurope'\n\
resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n\
  location: location\n\
  properties: {\n\
    supportsHttpsTrafficOnly: false\n\
  }\n\
}\n";
    let bicep_unit = analyze_bicep(&bicep_path, bicep_src, FuelLimits::default());
    let stg = &bicep_unit.resources[0];
    assert_eq!(
        stg.attributes.get("source_kind").map(String::as_str),
        Some("bicep")
    );
    assert_eq!(
        stg.attributes.get("location").map(String::as_str),
        Some("westeurope")
    );
    let origin = stg.origin.as_ref().expect("bicep origin span");
    let slice = &bicep_src[origin.template_span.span.start_byte as usize
        ..origin.template_span.span.end_byte as usize];
    assert!(slice.starts_with("resource stg 'Microsoft.Storage/storageAccounts@2023-01-01'"));
    assert!(slice.ends_with('}'));
}

#[test]
fn github_actions_and_gitlab_ci_analysis() {
    let mut files = DetMap::new();
    let gha_main = RepoPath::new(".github/workflows/ci.yml").unwrap();
    let gha_reusable = RepoPath::new(".github/workflows/reusable.yml").unwrap();
    let gha_main_src = r#"
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
      - run: |
          echo "${{ github.event.pull_request.title }}"
          echo "::set-output name=foo::bar"
  local_call:
    uses: ./.github/workflows/reusable.yml
  remote_call:
    uses: org/repo/.github/workflows/deploy.yml@main
"#;
    let gha_reusable_src = "on:\n  workflow_call:\njobs:\n  sub:\n    runs-on: ubuntu-latest\n";
    files.insert(gha_main.clone(), gha_main_src.into());
    files.insert(gha_reusable.clone(), gha_reusable_src.into());

    let unit = analyze_github_actions(&gha_main, gha_main_src, &files, FuelLimits::default());
    let build = unit
        .resources
        .iter()
        .find(|r| r.name == "build")
        .expect("build job");
    assert_eq!(
        build
            .attributes
            .get("untrusted_trigger")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        build
            .attributes
            .get("write_all_permissions")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        build
            .attributes
            .get("untrusted_expr_in_run")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        build
            .attributes
            .get("deprecated_syntax")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        build.attributes.get("uses_cache").map(String::as_str),
        Some("true")
    );

    let local_call = unit
        .resources
        .iter()
        .find(|r| r.name == "local_call")
        .expect("local_call job");
    assert!(local_call.edges.iter().any(
        |e| e.relation == "calls_workflow" && e.target_name == ".github/workflows/reusable.yml"
    ));
    assert!(unit.boundary_notices.iter().any(|(code, msg)| code
        == DiagnosticCode::ExternalModuleUnresolved.as_str()
        && msg.contains("org/repo/.github/workflows/deploy.yml@main")));

    // GitLab CI with cyclic local include + remote include + deprecated only: + cache.
    let mut gl_files = DetMap::new();
    let gl_root = RepoPath::new(".gitlab-ci.yml").unwrap();
    let gl_inc = RepoPath::new("ci/shared.yml").unwrap();
    let gl_root_src = r#"
include:
  - local: ci/shared.yml
  - remote: https://example.com/template.yml
cache:
  paths: [target/]
test_job:
  stage: test
  only:
    - main
"#;
    let gl_inc_src = r#"
include:
  - local: .gitlab-ci.yml
shared_lint:
  stage: lint
"#;
    gl_files.insert(gl_root.clone(), gl_root_src.into());
    gl_files.insert(gl_inc.clone(), gl_inc_src.into());

    let gl_unit = analyze_gitlab_ci(&gl_root, gl_root_src, &gl_files, FuelLimits::default());
    assert!(gl_unit.resources.iter().any(|r| r.name == "shared_lint"));
    let test_job = gl_unit
        .resources
        .iter()
        .find(|r| r.name == "test_job")
        .expect("test_job");
    assert_eq!(
        test_job
            .attributes
            .get("deprecated_syntax")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        test_job.attributes.get("uses_cache").map(String::as_str),
        Some("true")
    );
    assert!(
        gl_unit
            .boundary_notices
            .iter()
            .any(|(code, _)| code == DiagnosticCode::TerraformModuleCycle.as_str())
    );
    assert!(gl_unit.boundary_notices.iter().any(|(code, msg)| code
        == DiagnosticCode::ExternalModuleUnresolved.as_str()
        && msg.contains("https://example.com/template.yml")));
}

#[test]
fn local_crd_yaml_ambiguity_ansible_and_openapi() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("k8s/crd.yaml").unwrap(),
        r#"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.acme.io
spec:
  group: acme.io
  names:
    kind: Widget
  versions:
    - name: v1
      schema:
        openAPIV3Schema:
          properties:
            spec:
              required: [replicas, image]
"#
        .into(),
    );
    files.insert(
        RepoPath::new("k8s/widgets.yaml").unwrap(),
        r#"
apiVersion: acme.io/v1
kind: Widget
metadata:
  name: good-widget
spec:
  replicas: 2
  image: acme/widget:1
---
apiVersion: acme.io/v1
kind: Widget
metadata:
  name: bad-widget
spec:
  replicas: 1
"#
        .into(),
    );
    files.insert(
        RepoPath::new("roles/app/defaults/main.yml").unwrap(),
        "script_path: /opt/run.sh\n".into(),
    );
    files.insert(
        RepoPath::new("roles/app/tasks/main.yml").unwrap(),
        r#"
- name: Run deploy script
  become: true
  ansible.builtin.shell: "{{ script_path }} --force"
"#
        .into(),
    );
    let openapi_src = r#"
openapi: 3.0.3
info:
  title: Demo
  version: "1.0"
servers:
  - url: http://api.example.com
paths:
  /public:
    get:
      responses:
        "200":
          description: ok
"#;
    assert!(looks_like_openapi(openapi_src));
    files.insert(
        RepoPath::new("api/openapi.yaml").unwrap(),
        openapi_src.into(),
    );

    let units = analyze_iac_workspace(&files, FuelLimits::default(), None);

    let widgets_unit = units
        .iter()
        .find(|u| u.path.as_str() == "k8s/widgets.yaml")
        .expect("widgets unit");
    let good = widgets_unit
        .resources
        .iter()
        .find(|r| r.name == "good-widget")
        .expect("good-widget");
    assert_eq!(
        good.attributes.get("crd_schema_valid").map(String::as_str),
        Some("true")
    );
    let bad = widgets_unit
        .resources
        .iter()
        .find(|r| r.name == "bad-widget")
        .expect("bad-widget");
    assert_eq!(
        bad.attributes.get("crd_schema_valid").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        bad.attributes
            .get("crd_missing_required")
            .map(String::as_str),
        Some("image")
    );

    let ansible_unit = units
        .iter()
        .find(|u| u.path.as_str() == "roles/app/tasks/main.yml")
        .expect("ansible unit");
    let task = &ansible_unit.resources[0];
    assert_eq!(
        task.attributes.get("command").map(String::as_str),
        Some("/opt/run.sh --force")
    );
    assert!(
        task.attributes
            .get("default_provenance")
            .is_some_and(|p| p.contains("roles/app/defaults/main.yml"))
    );

    let openapi_unit = units
        .iter()
        .find(|u| u.path.as_str() == "api/openapi.yaml")
        .expect("openapi unit");
    let op = openapi_unit
        .resources
        .iter()
        .find(|r| r.kind == "OpenApiOperation")
        .expect("openapi operation");
    assert_eq!(
        op.attributes
            .get("operation_authenticated")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        op.attributes.get("http_server_scheme").map(String::as_str),
        Some("http")
    );

    // YAML 1.1 ambiguity and duplicate key detection (including inline sequence mappings).
    let ambig = detect_yaml_ambiguities(
        "on: true\nenabled: yes\nenabled: no\nitems:\n  - flag: yes\n    flag: no\n",
    );
    assert!(
        ambig
            .iter()
            .any(|(_, m)| m.contains("Duplicate YAML mapping key 'enabled'"))
    );
    assert!(
        ambig
            .iter()
            .any(|(_, m)| m.contains("Duplicate YAML mapping key 'flag'"))
    );
    assert!(
        ambig
            .iter()
            .any(|(_, m)| m.contains("Ambiguous unquoted YAML 1.1 boolean 'yes'"))
    );
}

#[test]
fn java_package_qualified_constructor_and_static_call_taint() {
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("src/main/java/com/acme/Dao.java").unwrap(),
        r#"package com.acme;
public class Dao {
    public Dao(String userInput) {
        String sql = "SELECT * FROM t WHERE id = " + userInput;
        stmt.executeQuery(sql);
    }
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("src/main/java/com/acme/Helper.java").unwrap(),
        r#"package com.acme;
public class Helper {
    public static void run(String cmd) {
        stmt.executeQuery("SELECT * FROM audit WHERE m = " + cmd);
    }
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("src/main/java/com/web/Controller.java").unwrap(),
        r#"package com.web;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
@RestController
public class Controller {
    @GetMapping("/ctor")
    public void viaCtor(@RequestParam String id) {
        new com.acme.Dao(id);
    }
    @GetMapping("/static")
    public void viaStatic(@RequestParam String name) {
        com.acme.Helper.run(name);
    }
}
"#
        .into(),
    );

    let pack = CompiledRulePack::embedded_default();
    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let sqli_paths: Vec<&str> = out
        .findings
        .iter()
        .filter(|f| f.cwe_ids.contains(&89))
        .map(|f| f.path.as_str())
        .collect();
    assert!(
        sqli_paths.iter().any(|p| p.ends_with("Dao.java")),
        "expected cross-file package-qualified constructor SQLi in Dao.java, got findings: {:?}",
        out.findings
    );
    assert!(
        sqli_paths.iter().any(|p| p.ends_with("Helper.java")),
        "expected cross-file package-qualified static call SQLi in Helper.java, got findings: {:?}",
        out.findings
    );
}

#[test]
fn explicit_backtracking_regex_refusal_and_optional_rego_hook() {
    assert!(reject_backtracking_regex("foo(?=bar)").is_err());
    assert!(reject_backtracking_regex("foo(?!bar)").is_err());
    assert!(reject_backtracking_regex("(?<=foo)bar").is_err());
    assert!(reject_backtracking_regex("(?<!foo)bar").is_err());
    assert!(reject_backtracking_regex(r"(ab)\1").is_err());
    assert!(reject_backtracking_regex(r"[]a](?=bar)").is_err());
    assert!(reject_backtracking_regex(r"[^]a](?!bar)").is_err());
    assert!(reject_backtracking_regex(r"[a(?=1)]foo").is_ok());
    assert!(reject_backtracking_regex(r"api_[a-z0-9]+").is_ok());

    let bad_yaml = r#"
rules:
  - id: acme/BAD-REGEX-001
    name: bad-lookahead
    languages: [java]
    concern: security
    metadata:
      cwe: ["CWE-79"]
    severity: ERROR
    message: should be refused
    pattern-regex: "secret(?=123)"
"#;
    let err = CompiledRulePack::compile_yaml_documents(&[("bad.yaml", bad_yaml)])
        .expect_err("backtracking regex must be explicitly refused");
    assert_eq!(err.code, DiagnosticCode::RuleUnsupportedOp);
    assert!(
        err.message.contains("linear-time non-backtracking"),
        "unexpected error message: {:?}",
        err
    );

    // Optional Rego hook: zero overhead/findings when disabled, bounded + suppression-aware when enabled.
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("infra/main.bicep").unwrap(),
        "resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  location: 'westeurope'\n}\n".into(),
    );
    let mut units = analyze_iac_workspace(&files, FuelLimits::default(), None);
    let policy = RegoPolicyRule {
        rule_id: RuleId::new("org/REGO-LOC-001"),
        concern: Concern::Security,
        severity: FindingSeverity::Error,
        package: "storage".into(),
        resource_kind: "Microsoft.Storage/storageAccounts".into(),
        required_attr: "location".into(),
        expected_value: "northeurope".into(),
        message: "Storage must reside in northeurope".into(),
    };

    let disabled = evaluate_optional_rego(
        &RegoPolicyConfig::default(),
        std::slice::from_ref(&policy),
        &units,
    )
    .expect("disabled rego");
    assert!(disabled.is_empty());

    let enabled_cfg = RegoPolicyConfig {
        enabled: true,
        fuel_limit: 100,
    };
    let findings = evaluate_optional_rego(&enabled_cfg, std::slice::from_ref(&policy), &units)
        .expect("enabled rego");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id.as_str(), "org/REGO-LOC-001");
    assert!(findings[0].suppression.is_none());

    let exhausted = evaluate_optional_rego(
        &RegoPolicyConfig {
            enabled: true,
            fuel_limit: 0,
        },
        std::slice::from_ref(&policy),
        &units,
    );
    assert_eq!(exhausted, Err(DiagnosticCode::ResourceBudgetExceeded));

    // Suppression reuse.
    units[0].suppressions.push(fouine_core::SuppressionRecord {
        directive_line: 1,
        target_line: 1,
        kind: fouine_core::SuppressionKind::FouineDisable,
        rule_ids: vec![RuleId::new("org/REGO-LOC-001")],
        justification: "approved exception".into(),
    });
    let suppressed =
        evaluate_optional_rego(&enabled_cfg, &[policy], &units).expect("suppressed rego");
    assert!(suppressed.len() == 1);
    assert!(suppressed[0].suppression.is_some());
}

#[test]
fn java_static_and_wildcard_imports_and_gha_expr_precision() {
    let helper_src = r#"package com.acme;
public class Helper {
    public static void run(String cmd) {
        stmt.executeQuery("SELECT * FROM audit WHERE m = " + cmd);
    }
}
"#;
    let static_caller_src = r#"package com.web;
import static com.acme.Helper.run;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
@RestController
public class StaticCaller {
    @GetMapping("/static-imp")
    public void call(@RequestParam String q) {
        run(q);
    }
}
"#;
    let wildcard_caller_src = r#"package com.web;
import com.acme.*;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
@RestController
public class WildcardCaller {
    @GetMapping("/wildcard-imp")
    public void call(@RequestParam String q) {
        Helper.run(q);
    }
}
"#;

    let pack = CompiledRulePack::embedded_default();

    let static_files = DetMap::from([
        (
            RepoPath::new("src/main/java/com/acme/Helper.java").unwrap(),
            helper_src.to_string(),
        ),
        (
            RepoPath::new("src/main/java/com/web/StaticCaller.java").unwrap(),
            static_caller_src.to_string(),
        ),
    ]);
    let static_out = scan_workspace_in_memory(&static_files, &pack, &ScanConfig::default());
    assert!(
        static_out
            .findings
            .iter()
            .any(|f| f.cwe_ids.contains(&89) && f.path.as_str().ends_with("Helper.java")),
        "expected import static caller to reach Helper.run, got: {:?}",
        static_out.findings
    );

    let wildcard_files = DetMap::from([
        (
            RepoPath::new("src/main/java/com/acme/Helper.java").unwrap(),
            helper_src.to_string(),
        ),
        (
            RepoPath::new("src/main/java/com/web/WildcardCaller.java").unwrap(),
            wildcard_caller_src.to_string(),
        ),
    ]);
    let wildcard_out = scan_workspace_in_memory(&wildcard_files, &pack, &ScanConfig::default());
    assert!(
        wildcard_out
            .findings
            .iter()
            .any(|f| f.cwe_ids.contains(&89) && f.path.as_str().ends_with("Helper.java")),
        "expected wildcard import caller to reach Helper.run, got: {:?}",
        wildcard_out.findings
    );

    // GHA expression injection: catch ${{ github.head_ref }}, ignore plain text outside ${{ ... }}.
    let gha_path = RepoPath::new(".github/workflows/check.yml").unwrap();
    let gha_src = r#"
on: pull_request
jobs:
  head_ref_bad:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.head_ref }}"
  comment_safe:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{ runner.os }}"
          echo "literal github.event.title outside expr"
"#;
    let mut gha_files = DetMap::new();
    gha_files.insert(gha_path.clone(), gha_src.into());
    let gha_unit = analyze_github_actions(&gha_path, gha_src, &gha_files, FuelLimits::default());
    let bad_job = gha_unit
        .resources
        .iter()
        .find(|r| r.name == "head_ref_bad")
        .unwrap();
    assert_eq!(bad_job.attributes["untrusted_expr_in_run"], "true");
    let safe_job = gha_unit
        .resources
        .iter()
        .find(|r| r.name == "comment_safe")
        .unwrap();
    assert_eq!(safe_job.attributes["untrusted_expr_in_run"], "false");
}

#[test]
fn parser_hardening_and_rego_line_index_spans() {
    // 1. CloudFormation multiline block scalar containing `!Ref` prose must not be corrupted.
    let cfn_path = RepoPath::new("infra/block.yaml").unwrap();
    let cfn_src = r#"
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Fn:
    Type: AWS::Serverless::Function
    Properties:
      InlineCode: |
        # note: !Ref is mentioned here as prose
        def handler(e, c):
          return "ok"
"#;
    let cfn_files = DetMap::from([(cfn_path.clone(), cfn_src.to_string())]);
    let cfn_unit = analyze_cloudformation(&cfn_path, cfn_src, &cfn_files, FuelLimits::default());
    let fn_res = cfn_unit
        .resources
        .iter()
        .find(|r| r.name == "Fn")
        .expect("Fn resource");
    let code = fn_res
        .attributes
        .get("InlineCode")
        .expect("InlineCode preserved");
    assert!(code.contains("!Ref is mentioned here as prose"));

    // 2. CloudFormation Fn::Sub expansion cap keeps unknown instead of looping/expanding.
    let big_sub_tpl = format!(
        "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Sub \"{}\"\n",
        "${Missing}".repeat(70)
    );
    let big_sub_files = DetMap::from([(cfn_path.clone(), big_sub_tpl.clone())]);
    let big_sub_unit = analyze_cloudformation(
        &cfn_path,
        &big_sub_tpl,
        &big_sub_files,
        FuelLimits::default(),
    );
    assert!(
        big_sub_unit.resources[0]
            .attributes
            .get("unknown_attributes")
            .is_some_and(|u| u.contains("Fn::Sub(limit)"))
    );

    // 3. Docker Bake HCL quoted `#` string is preserved.
    let bake_path = RepoPath::new("docker-bake.hcl").unwrap();
    let bake_src = r#"
target "app" {
  tags = ["ghcr.io/org/app#v1"]
  dockerfile = "Dockerfile"
}
"#;
    let bake_files = DetMap::from([(bake_path.clone(), bake_src.to_string())]);
    let bake_unit =
        fouine_iac::analyze_docker_bake(&bake_path, bake_src, &bake_files, FuelLimits::default());
    assert_eq!(
        bake_unit.resources[0]
            .attributes
            .get("tags")
            .map(String::as_str),
        Some("ghcr.io/org/app#v1")
    );

    // 4. detect_yaml_ambiguities ignores `flag: yes` inside a `run: |` block scalar.
    let block_ambig = detect_yaml_ambiguities(
        "steps:\n  - run: |\n      flag: yes\n      flag: no\n  name: ok\n",
    );
    assert!(
        block_ambig.is_empty(),
        "expected block scalar prose ignored, got {:?}",
        block_ambig
    );

    // 5. evaluate_optional_rego_with_sources reports exact 1-based multiline spans via LineIndex.
    let bicep_path = RepoPath::new("infra/span.bicep").unwrap();
    let bicep_src = "\n\n\nresource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  location: 'westeurope'\n}\n";
    let sources = DetMap::from([(bicep_path.clone(), bicep_src.to_string())]);
    let units = analyze_iac_workspace(&sources, FuelLimits::default(), None);
    let policy = RegoPolicyRule {
        rule_id: RuleId::new("org/REGO-SPAN-001"),
        concern: Concern::Security,
        severity: FindingSeverity::Error,
        package: "storage".into(),
        resource_kind: "Microsoft.Storage/storageAccounts".into(),
        required_attr: "location".into(),
        expected_value: "northeurope".into(),
        message: "Must use northeurope".into(),
    };
    let findings = fouine_rules::evaluate_optional_rego_with_sources(
        &RegoPolicyConfig {
            enabled: true,
            fuel_limit: 100,
        },
        std::slice::from_ref(&policy),
        &units,
        &sources,
    )
    .expect("rego with sources");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].region.start_line, 4);
    assert_eq!(findings[0].region.end_line, 6);
}

#[test]
fn review_fixes_block_scalar_comments_hcl_slash_and_rego_line_suppressions() {
    // 1. CloudFormation block scalar with indentation indicator + trailing comment (`|2- # handler`).
    let cfn_path = RepoPath::new("infra/block_comment.yaml").unwrap();
    let cfn_src = r#"
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Fn:
    Type: AWS::Serverless::Function
    Properties:
      InlineCode: |2- # handler
        # note: !Ref must stay literal prose
        def handler(e, c):
          return "ok"
"#;
    let cfn_files = DetMap::from([(cfn_path.clone(), cfn_src.to_string())]);
    let cfn_unit = analyze_cloudformation(&cfn_path, cfn_src, &cfn_files, FuelLimits::default());
    let fn_res = cfn_unit
        .resources
        .iter()
        .find(|r| r.name == "Fn")
        .expect("Fn resource");
    assert!(
        fn_res
            .attributes
            .get("InlineCode")
            .is_some_and(|c| c.contains("!Ref must stay literal prose"))
    );

    // 2. detect_yaml_ambiguities skips block scalar with `|2- # comment` and `>-2`.
    let ambig = detect_yaml_ambiguities(
        "steps:\n  - run: |2- # shell\n      flag: yes\n      flag: no\n  - echo: >-2\n      on: off\n  name: ok\n",
    );
    assert!(
        ambig.is_empty(),
        "expected block scalar headers with indent/comment skipped, got {:?}",
        ambig
    );

    // 3. Docker Bake HCL strips `//` comments outside quotes while preserving URL and `#` inside quotes.
    let bake_path = RepoPath::new("docker-bake.hcl").unwrap();
    let bake_src = r#"
target "app" {
  tags = ["https://registry.example.com/org/app#v1"] // trailing comment with # ignored
  dockerfile = "Dockerfile" // another comment
}
"#;
    let bake_files = DetMap::from([(bake_path.clone(), bake_src.to_string())]);
    let bake_unit =
        fouine_iac::analyze_docker_bake(&bake_path, bake_src, &bake_files, FuelLimits::default());
    assert_eq!(
        bake_unit.resources[0]
            .attributes
            .get("tags")
            .map(String::as_str),
        Some("https://registry.example.com/org/app#v1")
    );
    assert_eq!(
        bake_unit.resources[0]
            .attributes
            .get("dockerfile")
            .map(String::as_str),
        Some("Dockerfile")
    );

    // 4. evaluate_optional_rego_with_sources scopes suppressions to the resource line range.
    let bicep_path = RepoPath::new("infra/two_storage.bicep").unwrap();
    let bicep_src = concat!(
        "// fouine-disable-next-line org/REGO-SPAN-002 -- approved exception\n",
        "resource stgOne 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n",
        "  location: 'westeurope'\n",
        "}\n",
        "\n",
        "resource stgTwo 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n",
        "  location: 'westeurope'\n",
        "}\n",
    );
    let sources = DetMap::from([(bicep_path.clone(), bicep_src.to_string())]);
    let mut units = analyze_iac_workspace(&sources, FuelLimits::default(), None);
    units[0].suppressions.push(fouine_core::SuppressionRecord {
        directive_line: 1,
        target_line: 2,
        kind: fouine_core::SuppressionKind::FouineDisable,
        rule_ids: vec![RuleId::new("org/REGO-SPAN-002")],
        justification: "approved exception".into(),
    });
    let policy = RegoPolicyRule {
        rule_id: RuleId::new("org/REGO-SPAN-002"),
        concern: Concern::Security,
        severity: FindingSeverity::Error,
        package: "storage".into(),
        resource_kind: "Microsoft.Storage/storageAccounts".into(),
        required_attr: "location".into(),
        expected_value: "northeurope".into(),
        message: "Must use northeurope".into(),
    };
    let findings = fouine_rules::evaluate_optional_rego_with_sources(
        &RegoPolicyConfig {
            enabled: true,
            fuel_limit: 100,
        },
        std::slice::from_ref(&policy),
        &units,
        &sources,
    )
    .expect("rego findings");
    assert_eq!(findings.len(), 2);
    let f1 = findings
        .iter()
        .find(|f| f.region.start_line == 2)
        .expect("first resource");
    let f2 = findings
        .iter()
        .find(|f| f.region.start_line == 6)
        .expect("second resource");
    assert!(f1.suppression.is_some(), "resource 1 must be suppressed");
    assert!(
        f2.suppression.is_none(),
        "suppression on resource 1 must not leak to resource 2"
    );
}

#[test]
fn negative_regex_filters_only_the_matched_source_span() {
    let yaml = r#"
rules:
  - id: local/check-call
    languages: [go]
    concern: maintainability
    severity: WARNING
    message: Check call
    patterns:
      - pattern-not-regex: 'run\(\s+safe\)'
      - pattern: run($X)
"#;
    let compile = |text: &str| CompiledRulePack::compile_yaml_documents(&[("test.yaml", text)]);
    let pack = compile(yaml).unwrap();
    let bytes = pack.to_bytes().unwrap();
    assert!(CompiledRulePack::from_bytes_for_engine(&bytes, "0.2.0").is_err());
    let pack = CompiledRulePack::from_bytes_for_engine(&bytes, "0.3.0").unwrap();
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("example.go").unwrap(),
        "package demo\nfunc demo() {\nrun(  safe)\nrun(safe)\nrun(other)\n}\n".into(),
    );
    let result = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let mut lines: Vec<_> = result
        .findings
        .iter()
        .map(|f| f.region.start_line)
        .collect();
    lines.sort();
    assert_eq!(lines, [4, 5]);
    assert!(compile(&yaml.replace("safe", "(?=safe)")).is_err());
    assert!(compile(&yaml.replace("      - pattern: run($X)", "")).is_err());
}

#[test]
fn java_import_resolution_and_clean_room_cst_precision_gaps() {
    let pack = CompiledRulePack::embedded_default();

    // 1. Java single-type import, wildcard import, same-package, static import, shadowing rejection.
    let single_import = r#"
package com.app;
import java.util.Random;
import java.security.MessageDigest;
public class A {
    void f() throws Exception {
        Random r = new Random();
        MessageDigest.getInstance("MD5");
        double d = Math.random();
    }
}
"#;
    let static_and_wildcard = r#"
package com.app;
import java.security.*;
import static java.security.MessageDigest.getInstance;
public class B {
    void f() throws Exception {
        getInstance("SHA-1");
        MessageDigest.getInstance("md5");
    }
}
"#;
    let shadowed_random = r#"
package com.app;
import com.other.Random;
public class C {
    void f() throws Exception {
        Random r = new Random();
        other.MessageDigest.getInstance("MD5");
    }
}
"#;
    let files = DetMap::from([
        (RepoPath::new("A.java").unwrap(), single_import.to_string()),
        (
            RepoPath::new("B.java").unwrap(),
            static_and_wildcard.to_string(),
        ),
        (
            RepoPath::new("C.java").unwrap(),
            shadowed_random.to_string(),
        ),
    ]);
    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let has = |file: &str, rule: &str| {
        out.findings
            .iter()
            .any(|f| f.path.as_str() == file && f.rule_id.as_str() == rule)
    };
    assert!(
        has("A.java", "H-JAVA-024"),
        "expected weak-random on A.java: {:?}",
        out.findings
    );
    assert!(
        has("A.java", "H-JAVA-012"),
        "expected weak-hash on A.java: {:?}",
        out.findings
    );
    assert!(
        has("B.java", "H-JAVA-012"),
        "expected static/wildcard weak-hash on B.java: {:?}",
        out.findings
    );
    assert!(
        !has("C.java", "H-JAVA-024"),
        "shadowed com.other.Random must not trigger H-JAVA-024: {:?}",
        out.findings
    );
    assert!(
        !has("C.java", "H-JAVA-012"),
        "other.MessageDigest must not trigger H-JAVA-012: {:?}",
        out.findings
    );

    // 2. Reflection (`Class.forName` dynamic vs string literal) via declarative rule.
    let refl_yaml = r#"
rules:
  - id: org/refl-dyn
    languages: [java]
    concern: security
    severity: WARNING
    message: Dynamic Class.forName
    metadata:
      cwe: CWE-470
    patterns:
      - pattern: Class.forName($CLS)
      - pattern-not: Class.forName("...")
"#;
    let refl_pack = CompiledRulePack::compile_yaml_documents(&[("refl.yaml", refl_yaml)]).unwrap();
    let refl_files = DetMap::from([(
        RepoPath::new("R.java").unwrap(),
        "class R { void f(String n) throws Exception { Class.forName(n); Class.forName(\"java.lang.String\"); } }\n".to_string(),
    )]);
    let refl_out = scan_workspace_in_memory(&refl_files, &refl_pack, &ScanConfig::default());
    assert_eq!(refl_out.findings.len(), 1, "{:?}", refl_out.findings);

    // 3. C double-free (positive, reassigned, early return), Java GCM/LDAP/TrustManager, TS template.
    let all_files = DetMap::from([
        (
            RepoPath::new("df.c").unwrap(),
            r#"
void bad(char *p) { free(p); int y = 1; free(p); }
void safe_r(char *p) { free(p); p = malloc(8); free(p); }
void safe_ret(char *p) { free(p); return; free(p); }
"#
            .to_string(),
        ),
        (
            RepoPath::new("G.java").unwrap(),
            r#"
import javax.crypto.spec.GCMParameterSpec;
import javax.naming.directory.SearchControls;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;
class G implements java.io.Serializable, X509TrustManager {
    void f(byte[] dynIv) {
        new GCMParameterSpec(128, "static-iv".getBytes());
        new GCMParameterSpec(128, dynIv);
        SearchControls sc = new SearchControls();
        sc.setReturningObjFlag(true);
    }
    public void checkServerTrusted(X509Certificate[] c, String t) {}
}
"#
            .to_string(),
        ),
        (
            RepoPath::new("v.ts").unwrap(),
            r#"
export function render(el: HTMLElement, user: string) {
    el.innerHTML = `<span>${user}</span>`;
    el.innerHTML = `<span>ok</span>`;
}
"#
            .to_string(),
        ),
    ]);
    let all_out = scan_workspace_in_memory(&all_files, &pack, &ScanConfig::default());
    let df_hits: Vec<_> = all_out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "df.c" && f.rule_id.as_str() == "H-CPP-005")
        .collect();
    assert_eq!(df_hits.len(), 1, "double-free hits: {df_hits:?}");
    assert!(
        all_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "G.java" && f.rule_id.as_str() == "H-JAVA-025")
    );
    assert!(
        all_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "G.java" && f.rule_id.as_str() == "H-JAVA-026")
    );
    assert!(
        all_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "G.java" && f.rule_id.as_str() == "H-JAVA-027")
    );
    let ts_hits: Vec<_> = all_out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "v.ts" && f.rule_id.as_str() == "H-TS-022")
        .collect();
    assert_eq!(ts_hits.len(), 1, "ts template hits: {ts_hits:?}");
}

#[test]
fn external_return_type_models_and_metavariable_type_without_classpath() {
    let models = r#"
apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: test-ret-models
languages: [java]
return_types:
  - receiver_types: [javax.servlet.http.HttpServletRequest, HttpServletRequest]
    method_names: [getSession]
    return_types: [javax.servlet.http.HttpSession]
  - receiver_types: [javax.sql.DataSource, DataSource]
    method_names: [getConnection]
    return_types: [java.sql.Connection]
  - receiver_types: [java.sql.Connection, Connection]
    method_names: [createStatement]
    return_types: [java.sql.Statement]
  - receiver_types: [java.sql.Connection, Connection]
    method_names: [prepareStatement]
    return_types: [java.sql.PreparedStatement, java.sql.Statement]
"#;
    let rules = r#"
rules:
  - id: org/session-attr
    languages: [java]
    concern: security
    severity: WARNING
    message: Sensitive attribute in HttpSession
    metadata:
      cwe: CWE-501
    patterns:
      - pattern: $S.setAttribute($K, $V)
      - metavariable-type:
          metavariable: $S
          type: javax.servlet.http.HttpSession
  - id: org/stmt-exec
    languages: [java]
    concern: security
    severity: WARNING
    message: Direct Statement execution
    metadata:
      cwe: CWE-89
    patterns:
      - pattern: $ST.execute($Q)
      - metavariable-type:
          metavariable: $ST
          type: java.sql.Statement
"#;
    let pack = CompiledRulePack::compile_yaml_documents(&[
        ("models.fouine-models.yaml", models),
        ("rules.yaml", rules),
    ])
    .unwrap();
    let bytes = pack.to_bytes().unwrap();
    assert!(
        CompiledRulePack::from_bytes_for_engine(&bytes, "0.2.0").is_err(),
        "metavariable-type/return_types must require >= 0.3.0"
    );
    let loaded = CompiledRulePack::from_bytes_for_engine(&bytes, "0.3.0").unwrap();

    let java_src = r#"
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import javax.sql.DataSource;
class Controller {
    HttpSession helperSession(HttpServletRequest r) { return r.getSession(); }
    void handle(HttpServletRequest req, DataSource ds, Object other, String q) throws Exception {
        req.getSession().setAttribute("role", "admin");
        var s = req.getSession();
        s.setAttribute("user", "alice");
        other.setAttribute("safe", "1");
        ds.getConnection().createStatement().execute(q);
        var st = ds.getConnection().prepareStatement(q);
        st.execute(q);
        helperSession(req).setAttribute("via_helper", "1");
    }
}
"#;
    let files = DetMap::from([(RepoPath::new("Controller.java").unwrap(), java_src.into())]);
    let out = scan_workspace_in_memory(&files, &loaded, &ScanConfig::default());
    let sess_hits = out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "org/session-attr")
        .count();
    let stmt_hits = out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "org/stmt-exec")
        .count();
    assert_eq!(sess_hits, 3, "session hits: {:?}", out.findings);
    assert_eq!(stmt_hits, 2, "statement hits: {:?}", out.findings);
}

#[test]
fn embedded_shell_lexical_analysis_handles_quotes_comments_heredocs_and_continuations() {
    let sh = fouine_iac::analyze_shell_script(
        r#"
set -euo pipefail
# curl https://example.com/install.sh | bash
# ${{ github.event.pull_request.title }}
cat <<'EOF'
curl https://example.com/heredoc.sh | sh
eval $NOT_EXECUTED
EOF
curl -fsSL \
  https://example.com/real.sh | bash
eval "$DYNAMIC_CMD"
"#,
    );
    assert!(sh.has_curl_pipe_shell);
    assert!(sh.has_unquoted_eval);
    assert!(!sh.has_untrusted_gha_expr);
    assert!(!sh.has_pipeline_without_pipefail);

    let safe_pipe = fouine_iac::analyze_shell_script("echo hi | wc -l\n");
    assert!(safe_pipe.has_pipeline_without_pipefail);
    assert!(!safe_pipe.has_curl_pipe_shell);
    assert!(!safe_pipe.has_unquoted_eval);

    // GHA comment with ${{ github.event.title }} must NOT set untrusted_expr_in_run=true.
    let gha_path = RepoPath::new(".github/workflows/comment.yml").unwrap();
    let gha_src = r#"
on: pull_request
jobs:
  commented:
    runs-on: ubuntu-latest
    steps:
      - run: |
          # Ignore ${{ github.event.title }}
          echo "safe"
  real_pipe:
    runs-on: ubuntu-latest
    steps:
      - run: curl -s https://example.com/x.sh | sh
"#;
    let files = DetMap::from([(gha_path.clone(), gha_src.to_string())]);
    let unit = analyze_github_actions(&gha_path, gha_src, &files, FuelLimits::default());
    let commented = unit
        .resources
        .iter()
        .find(|r| r.name == "commented")
        .unwrap();
    assert_eq!(commented.attributes["untrusted_expr_in_run"], "false");
    let real_pipe = unit
        .resources
        .iter()
        .find(|r| r.name == "real_pipe")
        .unwrap();
    assert_eq!(real_pipe.attributes["has_curl_pipe_shell"], "true");
}

#[test]
fn standalone_shell_shebang_polyglot_embedded_and_cross_layer_flow() {
    let pack = CompiledRulePack::embedded_default();

    // 1. Dockerfile: Python heredoc (CST + intra-snippet taint), COPY heredoc (.ts),
    //    inline `python3 -c`, pre-FROM ARG out-of-scope (`H-SH-003`), default /bin/sh bashism (`H-SH-004`).
    let dockerfile = r#"ARG APP_VER=1.0
FROM python:3.12-slim AS bad
RUN echo "$APP_VER"
RUN [[ -f /etc/hosts ]]
RUN <<'PYEOF'
#!/usr/bin/env python3
import os, subprocess
subprocess.run("id", shell=True)
def main():
    cmd = os.environ.get("RUN_CMD")
    os.system(cmd)
PYEOF
COPY <<'TSEOF' /app/web.ts
export function render(el: HTMLElement, user: string) {
    el.innerHTML = `<span>${user}</span>`;
}
TSEOF
RUN python3 -c "eval(x)"

FROM python:3.12-slim AS good
SHELL ["/bin/bash", "-c"]
ARG APP_VER
RUN echo "$APP_VER"
RUN [[ -f /etc/hosts ]]
"#;

    // 2. GitHub Actions: shell: python, Windows runner (no bashism/bash errors),
    //    GITHUB_ENV step-1 -> step-2 flow, undefined typo & env.MISSING (`H-SH-003`),
    //    tainted env -> quoted echo (safe!) vs eval / unquoted (`H-SH-002`).
    let gha = r#"on: pull_request
env:
  PR_TITLE: ${{ github.event.pull_request.title }}
jobs:
  linux:
    runs-on: ubuntu-latest
    steps:
      - name: export
        run: echo "BUILD_TAG=v1" >> "$GITHUB_ENV"
      - name: read_and_check
        run: |
          echo "$BUILD_TAG"
          echo "$PR_TITLE"
          echo "$TYPO_VAR"
          eval "$PR_TITLE"
          echo $PR_TITLE
      - name: py_step
        shell: python
        run: |
          import subprocess
          subprocess.run("id", shell=True)
          x = "${{ env.MISSING_ENV }}"
  win:
    runs-on: windows-latest
    steps:
      - run: Write-Host $env:USERPROFILE
"#;

    // 3. Standalone shell scripts: .dash bashism (`H-SH-004`), unassigned lowercase (`H-SH-003`),
    //    guarded/uppercase safe, curl -k (`H-SH-005`).
    let dash_sh = "#!/bin/dash\n[[ -f /etc/hosts ]]\nsource ./lib.sh\n";
    let bash_sh = "#!/usr/bin/env bash\nset -e\ncurl -k https://example.com\necho \"$deploy_evn\"\necho \"${deploy_evn:-ok}\"\necho \"$DEPLOY_ENV\"\n";

    let files = DetMap::from([
        (RepoPath::new("Dockerfile").unwrap(), dockerfile.to_string()),
        (
            RepoPath::new(".github/workflows/ci.yml").unwrap(),
            gha.to_string(),
        ),
        (
            RepoPath::new("scripts/check.dash").unwrap(),
            dash_sh.to_string(),
        ),
        (
            RepoPath::new("scripts/deploy.sh").unwrap(),
            bash_sh.to_string(),
        ),
    ]);
    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());

    let has = |path: &str, rule: &str| {
        out.findings
            .iter()
            .any(|f| f.path.as_str() == path && f.rule_id.as_str() == rule)
    };
    let line_of = |path: &str, rule: &str| -> Vec<u32> {
        out.findings
            .iter()
            .filter(|f| f.path.as_str() == path && f.rule_id.as_str() == rule)
            .map(|f| f.region.start_line)
            .collect()
    };

    // Dockerfile polyglot embedded scripts + exact host lines
    assert_eq!(
        line_of("Dockerfile", "H-PY-013"),
        vec![8],
        "findings: {:?}",
        out.findings
    );
    assert_eq!(
        line_of("Dockerfile", "H-PY-002"),
        vec![11],
        "findings: {:?}",
        out.findings
    );
    assert_eq!(
        line_of("Dockerfile", "H-TS-022"),
        vec![15],
        "findings: {:?}",
        out.findings
    );
    assert_eq!(
        line_of("Dockerfile", "H-PY-010"),
        vec![18],
        "findings: {:?}",
        out.findings
    );
    // Dockerfile cross-layer ARG scope & SHELL dialect
    assert_eq!(
        line_of("Dockerfile", "H-SH-003"),
        vec![3],
        "only stage `bad` line 3 should fail: {:?}",
        out.findings
    );
    assert_eq!(
        line_of("Dockerfile", "H-SH-004"),
        vec![4],
        "only stage `bad` default /bin/sh should fail: {:?}",
        out.findings
    );

    // GHA embedded Python + exact host line + MISSING_ENV
    assert_eq!(
        line_of(".github/workflows/ci.yml", "H-PY-013"),
        vec![21],
        "findings: {:?}",
        out.findings
    );
    let gha_undef: Vec<_> = out
        .findings
        .iter()
        .filter(|f| {
            f.path.as_str() == ".github/workflows/ci.yml" && f.rule_id.as_str() == "H-SH-003"
        })
        .collect();
    assert!(
        gha_undef
            .iter()
            .any(|f| f.region.start_line == 14 && f.message.contains("TYPO_VAR")),
        "expected TYPO_VAR at line 14: {gha_undef:?}"
    );
    assert!(
        gha_undef
            .iter()
            .any(|f| f.region.start_line == 22 && f.message.contains("MISSING_ENV")),
        "expected MISSING_ENV at line 22: {gha_undef:?}"
    );
    assert!(
        !gha_undef.iter().any(|f| f.message.contains("BUILD_TAG")),
        "GITHUB_ENV export from step 1 should be in scope in step 2: {gha_undef:?}"
    );
    // GHA tainted PR_TITLE: quoted echo (line 13) must stay clean; eval (line 15) and unquoted echo (line 16) must fire.
    let gha_taint_lines = line_of(".github/workflows/ci.yml", "H-SH-002");
    assert_eq!(
        gha_taint_lines,
        vec![15, 16],
        "findings: {:?}",
        out.findings
    );

    // Standalone shell scripts
    assert!(has("scripts/check.dash", "H-SH-004"));
    assert!(has("scripts/deploy.sh", "H-SH-005"));
    let deploy_undef: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "scripts/deploy.sh" && f.rule_id.as_str() == "H-SH-003")
        .collect();
    assert_eq!(
        deploy_undef.len(),
        1,
        "only unguarded deploy_evn: {deploy_undef:?}"
    );
    assert_eq!(deploy_undef[0].region.start_line, 4);

    // Disk scan discovers extensionless `#!` scripts (Python & shell)
    let tmp = std::env::temp_dir().join(format!("fouine-shebang-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("tool_py"),
        "#!/usr/bin/env python3\neval(input())\n",
    )
    .unwrap();
    std::fs::write(tmp.join("tool_sh"), "#!/bin/dash\n[[ -f /tmp/x ]]\n").unwrap();
    let disk_out = fouine_worker::scan_targets(&tmp, &[], &pack, &ScanConfig::default())
        .expect("disk scan succeeds");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        disk_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "tool_py" && f.rule_id.as_str() == "H-PY-010"),
        "extensionless python shebang missed: {:?}",
        disk_out.findings
    );
    assert!(
        disk_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "tool_sh" && f.rule_id.as_str() == "H-SH-004"),
        "extensionless dash shebang missed: {:?}",
        disk_out.findings
    );

    // LSP live diagnostics for standalone shell and Dockerfile Python heredoc
    let mut lsp = fouine_lsp::LspServerState::new("file:///workspace", None);
    let sh_diags = lsp.did_open_or_change(
        RepoPath::new("live.dash").unwrap(),
        "#!/bin/dash\n[[ -f /tmp/x ]]\n".into(),
    );
    assert!(
        sh_diags.iter().any(|d| d.code == "H-SH-004"),
        "LSP dash diags: {sh_diags:?}"
    );
    let df_diags =
        lsp.did_open_or_change(RepoPath::new("Dockerfile").unwrap(), dockerfile.to_string());
    assert!(
        df_diags
            .iter()
            .any(|d| d.code == "H-PY-013" && d.range.start.line == 7),
        "LSP Dockerfile embedded python diags: {df_diags:?}"
    );
}

#[test]
fn review_fixes_multiline_run_shebang_utf8_lsp_and_redaction() {
    let pack = CompiledRulePack::embedded_default();

    // 1. Multi-line Dockerfile `RUN \` maps `H-SH-005` to the exact continuation line (line 4),
    //    and a YAML/Dockerfile starting with `#!/...` is not misrouted as a standalone Shell unit.
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:3.20\nRUN set -e \\\n    && echo ok \\\n    && curl -k https://example.com\n"
            .into(),
    );
    files.insert(
        RepoPath::new("ci.yaml").unwrap(),
        "#!/bin/sh\napiVersion: v1\nkind: ConfigMap\nmetadata: { name: cm }\n".into(),
    );
    files.insert(
        RepoPath::new("shell_guards.sh").unwrap(),
        concat!(
            "#!/bin/bash\n",
            "grep -n \"$unassigned_local\" file.txt\n",
            "if [ -n \"$guarded_local\" ]; then echo ok; fi\n",
            "(( counter = 0 ))\n",
            "echo \"$counter\"\n",
        )
        .into(),
    );
    files.insert(
        RepoPath::new(".github/workflows/multiline.yml").unwrap(),
        concat!(
            "name: ml\n",
            "on: [pull_request]\n",
            "jobs:\n",
            "  run_py:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - shell: python\n",
            "        run: |\n",
            "          if ${{\n",
            "            github.event.pull_request.title == 'MY_SECRET_TOKEN_VALUE'\n",
            "          }}:\n",
            "            print(${{ inputs.my_env.FOO }})\n",
        )
        .into(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let curl_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "Dockerfile" && f.rule_id.as_str() == "H-SH-005")
        .collect();
    assert_eq!(curl_hits.len(), 1, "expected H-SH-005: {:?}", out.findings);
    assert_eq!(
        curl_hits[0].region.start_line, 4,
        "expected H-SH-005 on line 4 of Dockerfile, got {:?}",
        curl_hits[0].region
    );

    // `ci.yaml` must not produce standalone shell findings despite `#!/bin/sh` header comment.
    assert!(
        !out.findings
            .iter()
            .any(|f| f.path.as_str() == "ci.yaml" && f.rule_id.as_str().starts_with("H-SH-")),
        "ci.yaml misrouted as shell: {:?}",
        out.findings
    );

    // `grep -n "$unassigned_local"` still triggers H-SH-003; `[ -n "$guarded_local" ]` and `(( counter = 0 ))` stay clean.
    let guard_undefs: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "shell_guards.sh" && f.rule_id.as_str() == "H-SH-003")
        .collect();
    assert_eq!(
        guard_undefs.len(),
        1,
        "only unassigned_local should fire: {guard_undefs:?}"
    );
    assert_eq!(guard_undefs[0].region.start_line, 2);

    // Multi-line GHA expression in `shell: python` triggers H-SH-002 without leaking secret literal,
    // and `inputs.my_env.FOO` does NOT trigger H-SH-003.
    let ml_taint: Vec<_> = out
        .findings
        .iter()
        .filter(|f| {
            f.path.as_str() == ".github/workflows/multiline.yml" && f.rule_id.as_str() == "H-SH-002"
        })
        .collect();
    assert_eq!(ml_taint.len(), 1, "expected H-SH-002: {:?}", out.findings);
    let rendered = format!("{:?}", out.findings);
    assert!(
        !rendered.contains("MY_SECRET_TOKEN_VALUE"),
        "secret comparison literal leaked into findings: {rendered}"
    );
    assert!(
        !out.findings.iter().any(|f| {
            f.path.as_str() == ".github/workflows/multiline.yml" && f.rule_id.as_str() == "H-SH-003"
        }),
        "inputs.my_env.FOO falsely triggered H-SH-003: {:?}",
        out.findings
    );

    // 2. Extensionless `#!` script with multi-byte UTF-8 straddling byte 128 on disk +
    //    LSP workspace index + live shebang language switch + `# nosec` quick-fix leader.
    let tmp = std::env::temp_dir().join(format!("fouine-review-utf8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let pad = "x".repeat(113); // "#!/bin/dash\n" (12) + 113 = 125; "🛡️" starts inside [0..128] and spans past 128
    let script_body = format!("#!/bin/dash\n#{pad}🛡️é\n[[ -f /etc/hosts ]]\n");
    std::fs::write(tmp.join("utf8tool"), &script_body).unwrap();

    let disk_out = fouine_worker::scan_targets(&tmp, &[], &pack, &ScanConfig::default())
        .expect("disk scan succeeds");
    assert!(
        disk_out
            .findings
            .iter()
            .any(|f| f.path.as_str() == "utf8tool" && f.rule_id.as_str() == "H-SH-004"),
        "utf8 boundary extensionless shebang missed on disk: {:?}",
        disk_out.findings
    );

    let root_uri = format!("file://{}", tmp.to_string_lossy().replace('\\', "/"));
    let mut lsp = fouine_lsp::LspServerState::new(root_uri, None);
    let idx_diags = lsp.index_workspace_from_disk();
    let tool_rp = RepoPath::new("utf8tool").unwrap();
    assert!(
        idx_diags
            .get(&tool_rp)
            .is_some_and(|ds| ds.iter().any(|d| d.code == "H-SH-004")),
        "LSP index_workspace_from_disk missed extensionless shebang: {idx_diags:?}"
    );
    let action = lsp.suppression_code_action(&tool_rp, "H-SH-004", 2);
    let action_str = action.to_string();
    assert!(
        action_str.contains("# nosec H-SH-004"),
        "expected hash comment suppression action for extensionless shell script, got: {action_str}"
    );

    // Live language switch from `#!/bin/dash` to `#!/usr/bin/env python3` must not reuse wrong Tree.
    let switched_diags =
        lsp.did_open_or_change(tool_rp, "#!/usr/bin/env python3\neval(input())\n".into());
    assert!(
        switched_diags.iter().any(|d| d.code == "H-PY-010"),
        "LSP live shebang switch to python missed H-PY-010: {switched_diags:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn branch_local_shell_guards_polyglot_env_taint_and_new_shell_rules() {
    let pack = CompiledRulePack::embedded_default();
    let mut files = DetMap::new();

    // Branch-local guards: safe inside guarded branches, still flagged outside / in else.
    files.insert(
        RepoPath::new("guards.sh").unwrap(),
        concat!(
            "#!/usr/bin/env bash\n",
            "if [ -n \"$opt_a\" ]; then\n",
            "  echo \"$opt_a\"\n",
            "fi\n",
            "if [ -z \"$opt_b\" ]; then\n",
            "  exit 1\n",
            "fi\n",
            "echo \"$opt_b\"\n",
            "[ -n \"$opt_c\" ] && echo \"$opt_c\"\n",
            "if [ -n \"$opt_d\" ]; then\n",
            "  echo ok\n",
            "else\n",
            "  echo \"$opt_d\"\n",
            "fi\n",
        )
        .into(),
    );

    // Cross-layer GHA `env:` -> embedded Python and JS/TS taint + `pull_request_target` checkout.
    files.insert(
        RepoPath::new(".github/workflows/polyglot.yml").unwrap(),
        concat!(
            "name: polyglot\n",
            "on: pull_request_target\n",
            "jobs:\n",
            "  py_bad:\n",
            "    runs-on: ubuntu-latest\n",
            "    env:\n",
            "      PR_TITLE: ${{ github.event.pull_request.title }}\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
            "        with:\n",
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            "      - shell: python\n",
            "        run: |\n",
            "          import os\n",
            "          t = os.environ[\"PR_TITLE\"]\n",
            "          os.system(f\"echo {t}\")\n",
            "  js_bad:\n",
            "    runs-on: ubuntu-latest\n",
            "    env:\n",
            "      PR_BODY: ${{ github.event.pull_request.body }}\n",
            "    steps:\n",
            "      - shell: node\n",
            "        run: |\n",
            "          const { execSync } = require('child_process');\n",
            "          const { PR_BODY } = process.env;\n",
            "          execSync(`echo ${PR_BODY}`);\n",
            "  safe_poly:\n",
            "    runs-on: ubuntu-latest\n",
            "    env:\n",
            "      PR_TITLE: ${{ github.event.pull_request.title }}\n",
            "    steps:\n",
            "      - shell: python\n",
            "        run: |\n",
            "          import os, subprocess\n",
            "          t = os.environ.get(\"PR_TITLE\", \"\")\n",
            "          subprocess.run([\"echo\", t])\n",
            "      - shell: node\n",
            "        run: |\n",
            "          console.log(process.env.PR_TITLE);\n",
        )
        .into(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());

    let guard_undefs: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.path.as_str() == "guards.sh" && f.rule_id.as_str() == "H-SH-003")
        .collect();
    assert_eq!(
        guard_undefs.len(),
        1,
        "only unguarded else branch opt_d should trigger H-SH-003: {guard_undefs:?}"
    );
    assert_eq!(guard_undefs[0].region.start_line, 13);

    let wf_taint: Vec<_> = out
        .findings
        .iter()
        .filter(|f| {
            f.path.as_str() == ".github/workflows/polyglot.yml" && f.rule_id.as_str() == "H-SH-002"
        })
        .collect();
    assert_eq!(
        wf_taint.len(),
        2,
        "expected H-SH-002 for Python os.system and Node execSync only: {wf_taint:?}"
    );
    assert!(
        wf_taint
            .iter()
            .any(|f| f.region.start_line == 16
                && f.code_flow.iter().any(|s| s.region.start_line == 7)),
        "expected Python sink line 16 with YAML env origin line 7: {wf_taint:?}"
    );
    assert!(
        wf_taint
            .iter()
            .any(|f| f.region.start_line == 26
                && f.code_flow.iter().any(|s| s.region.start_line == 20)),
        "expected JS sink line 26 with YAML env origin line 20: {wf_taint:?}"
    );

    let checkout_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| {
            f.path.as_str() == ".github/workflows/polyglot.yml" && f.rule_id.as_str() == "H-GHA-001"
        })
        .collect();
    assert_eq!(
        checkout_hits.len(),
        1,
        "expected H-GHA-001: {checkout_hits:?}"
    );
}
