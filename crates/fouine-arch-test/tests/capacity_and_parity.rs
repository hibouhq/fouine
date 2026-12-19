//! Capacity, bounded cache eviction, pre-activation memory, and runtime-digest
//! parity tests (`ADR-006`, `ADR-019 §6`, `ADR-021 §4`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use fouine_bench::{RuntimeParityBudgetInput, evaluate_runtime_parity_and_budget};
use fouine_cache::LocalCas;
use fouine_cache::oci::{build_signed_pack_manifest, generate_ed25519_keypair, sha256_hex};
use fouine_core::{ContentDigest, DetMap, FuelLimits, RepoPath};
use fouine_ir::LanguageId;
use fouine_rules::CompiledRulePack;
use fouine_scheduler::ResourceBudget;
use fouine_worker::{ScanConfig, scan_directory, scan_workspace_in_memory};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fouine-cap-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_vm_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn mixed_rulepack_docs() -> [(&'static str, &'static str); 2] {
    [
        (
            "code.yaml",
            r#"rules:
  - id: cap/regex-http
    languages: [go]
    message: literal regex match
    severity: WARNING
    pattern-regex: 'http://insecure\.internal'
    metadata:
      cwe: CWE-319
  - id: cap/cst-exec
    languages: [python]
    message: cst exec call
    severity: ERROR
    pattern: 'eval($X)'
    metadata:
      cwe: CWE-95
  - id: cap/taint-cmd
    mode: taint
    languages: [go]
    message: taint command exec
    severity: ERROR
    pattern-sources:
      - pattern: os.Getenv(...)
    pattern-sinks:
      - pattern: exec.Command(...)
    metadata:
      cwe: CWE-78
"#,
        ),
        (
            "graph.yaml",
            r#"apiVersion: fouine.hibou.dev/v1
kind: RuleSet
rules:
  - kind: GraphRule
    id: cap/k8s-priv
    concern: security
    name: priv-container
    languages: [kubernetes]
    cwe: [CWE-250]
    severity: ERROR
    message: "Privileged container"
    match:
      kinds: [K8sContainer]
      where:
        - attr: privileged
          op: eq
          value: "true"
"#,
        ),
    ]
}

#[test]
fn mixed_pack_executes_all_four_engines_deterministically() {
    let pack = CompiledRulePack::compile_yaml_documents(&mixed_rulepack_docs())
        .expect("compile mixed pack");
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("main.go").unwrap(),
        r#"package main
import (
    "os"
    "os/exec"
)
func run() {
    url := "http://insecure.internal/api"
    _ = url
    cmd := os.Getenv("CMD")
    _ = exec.Command(cmd)
}
"#
        .to_string(),
    );
    files.insert(
        RepoPath::new("script.py").unwrap(),
        "def f(x):\n    return eval(x)\n".to_string(),
    );
    files.insert(
        RepoPath::new("deploy.yaml").unwrap(),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: example/web:latest
          securityContext:
            privileged: true
"#
        .to_string(),
    );

    let out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        ids.contains(&"cap/regex-http"),
        "missing regex finding: {ids:?}"
    );
    assert!(
        ids.contains(&"cap/cst-exec"),
        "missing cst finding: {ids:?}"
    );
    assert!(
        ids.contains(&"cap/taint-cmd"),
        "missing taint finding: {ids:?}"
    );
    assert!(
        ids.contains(&"cap/k8s-priv"),
        "missing graph finding: {ids:?}"
    );

    // Ensure repeated evaluation is deterministic.
    let out2 = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    assert_eq!(out.findings, out2.findings);
}

#[test]
fn common_and_absent_literals_preserve_lazy_compilation_and_parity() {
    let mut yaml = String::from("rules:\n");
    for i in 0..120 {
        let pat = if i % 2 == 0 {
            format!("ZXCV_ABSENT_LITERAL_{i}")
        } else {
            "http".to_string()
        };
        yaml.push_str(&format!(
            "  - id: lit/r{i}\n    languages: [go]\n    message: lit\n    severity: WARNING\n    pattern-regex: '{pat}'\n    metadata:\n      cwe: CWE-200\n"
        ));
    }
    let pack = CompiledRulePack::compile_yaml_documents(&[("lit.yaml", &yaml)]).unwrap();
    assert_eq!(
        pack.compiled_regex_count(),
        0,
        "no regex compiled before matching"
    );

    let src = "package p\nfunc f() string { return \"http://example\" }\n";
    let got_filtered = pack.match_top_level_regex_rules(LanguageId::Go, Some("a.go"), src);
    let after_count = pack.compiled_regex_count();
    assert!(
        after_count <= 60,
        "absent-literal rules must not compile regexes, got {after_count}"
    );
    assert_eq!(got_filtered.len(), 60);

    let mut files = DetMap::new();
    files.insert(RepoPath::new("a.go").unwrap(), src.to_string());
    let filtered_out = scan_workspace_in_memory(&files, &pack, &ScanConfig::default());
    let unfiltered_out = scan_workspace_in_memory(
        &files,
        &pack,
        &ScanConfig {
            debug_disable_prefilter: true,
            ..ScanConfig::default()
        },
    );
    assert_eq!(filtered_out.findings, unfiltered_out.findings);
}

#[test]
fn high_fanout_call_and_iac_graphs_match_across_thread_counts() {
    let pack = CompiledRulePack::compile_yaml_documents(&mixed_rulepack_docs()).unwrap();
    let mut files = DetMap::new();

    // 1-caller-to-64-callees Go fan-out.
    let mut go = String::from("package main\nimport (\"os\"; \"os/exec\")\n");
    go.push_str("func entry() {\n    x := os.Getenv(\"X\")\n");
    for i in 0..64 {
        go.push_str(&format!("    sink{i}(x)\n"));
    }
    go.push_str("}\n");
    for i in 0..64 {
        go.push_str(&format!(
            "func sink{i}(v string) {{ _ = exec.Command(v) }}\n"
        ));
    }
    files.insert(RepoPath::new("fanout.go").unwrap(), go);

    // 1-SecurityGroup-to-64-workloads Terraform fan-out.
    let mut tf = String::from(
        r#"resource "aws_security_group" "shared" {
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"#,
    );
    for i in 0..64 {
        tf.push_str(&format!(
            r#"resource "aws_instance" "node_{i}" {{
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.shared.id]
}}
"#
        ));
    }
    files.insert(RepoPath::new("main.tf").unwrap(), tf);

    let cfg_j1 = ScanConfig {
        budget: ResourceBudget {
            jobs: 1,
            max_memory_bytes: Some(512 * 1024 * 1024),
        },
        limits: FuelLimits::default(),
        ..ScanConfig::default()
    };
    let cfg_j4 = ScanConfig {
        budget: ResourceBudget {
            jobs: 4,
            max_memory_bytes: Some(512 * 1024 * 1024),
        },
        limits: FuelLimits::default(),
        ..ScanConfig::default()
    };
    let out1 = scan_workspace_in_memory(&files, &pack, &cfg_j1);
    let out4 = scan_workspace_in_memory(&files, &pack, &cfg_j4);
    assert_eq!(out1.findings, out4.findings);
    assert!(out1.iac_units > 0);
}

#[test]
fn concurrent_worker_jobs_and_cache_eviction_respect_byte_cap() {
    let pack = Arc::new(CompiledRulePack::compile_yaml_documents(&mixed_rulepack_docs()).unwrap());
    let cache_dir = TempDir::new("cas");
    let ws_base = TempDir::new("ws");

    // Pre-seed multiple revisions of a workspace so each thread writes distinct snapshots/packs.
    let mut workspaces = Vec::new();
    for rev in 0..8 {
        let dir = ws_base.path().join(format!("rev-{rev}"));
        fs::create_dir_all(&dir).unwrap();
        let padding = format!("// padding {rev} {}\n", "abcdef0123456789".repeat(256));
        fs::write(
            dir.join("main.go"),
            format!(
                "package main\nimport (\"os\"; \"os/exec\")\n{padding}func f{rev}() {{ _ = exec.Command(os.Getenv(\"K\")) }}\n"
            ),
        )
        .unwrap();
        workspaces.push(dir);
    }

    // Reference uncached output for rev 0.
    let ref_out = scan_directory(&workspaces[0], &pack, &ScanConfig::default()).unwrap();

    const MAX_CACHE_BYTES: u64 = 16 * 1024;
    let mut handles = Vec::new();
    for worker in 0..4 {
        let pack = Arc::clone(&pack);
        let cache_path = cache_dir.path().to_path_buf();
        let rev_paths: Vec<PathBuf> = workspaces
            .iter()
            .enumerate()
            .filter(|(idx, _)| idx % 2 == worker % 2)
            .map(|(_, p)| p.clone())
            .collect();
        handles.push(thread::spawn(move || {
            for p in rev_paths {
                let cfg = ScanConfig {
                    cache_dir: Some(cache_path.clone()),
                    max_cache_bytes: Some(MAX_CACHE_BYTES),
                    budget: ResourceBudget {
                        jobs: 2,
                        max_memory_bytes: Some(256 * 1024 * 1024),
                    },
                    ..ScanConfig::default()
                };
                let out = scan_directory(&p, &pack, &cfg).expect("cached scan succeeds");
                assert!(
                    out.findings
                        .iter()
                        .any(|f| f.rule_id.as_str() == "cap/taint-cmd"),
                    "worker {worker} lost finding on {}",
                    p.display()
                );
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let cas = LocalCas::new(cache_dir.path());
    let evicted = cas
        .evict_to_max_bytes(MAX_CACHE_BYTES)
        .expect("final eviction");
    assert!(
        evicted.remaining_bytes <= MAX_CACHE_BYTES,
        "cache {} exceeds budget {}",
        evicted.remaining_bytes,
        MAX_CACHE_BYTES
    );
    let total = cas.total_cache_bytes().expect("total cache bytes");
    assert!(
        total <= MAX_CACHE_BYTES,
        "disk total {total} > {MAX_CACHE_BYTES}"
    );

    // Post-eviction scan must match uncached baseline bit-for-bit.
    let after_out = scan_directory(
        &workspaces[0],
        &pack,
        &ScanConfig {
            cache_dir: Some(cache_dir.path().to_path_buf()),
            max_cache_bytes: Some(MAX_CACHE_BYTES),
            ..ScanConfig::default()
        },
    )
    .unwrap();
    assert_eq!(after_out.findings, ref_out.findings);
}

#[test]
fn pre_activation_memory_stays_bounded_for_2000_rule_mixed_pack() {
    let mut code_yaml = String::from("rules:\n");
    let mut graph_yaml = String::from("apiVersion: fouine.hibou.dev/v1\nkind: RuleSet\nrules:\n");
    for i in 0..2_000 {
        if i % 4 == 0 {
            code_yaml.push_str(&format!(
                "  - id: mem/rx{i}\n    languages: [go]\n    message: m\n    severity: WARNING\n    pattern-regex: 'ABSENT_MEM_TOK_{i}_[0-9]+'\n    metadata:\n      cwe: CWE-200\n"
            ));
        } else if i % 4 == 1 {
            code_yaml.push_str(&format!(
                "  - id: mem/cst{i}\n    languages: [python]\n    message: m\n    severity: WARNING\n    pattern: 'dangerous_call_{i}($X)'\n    metadata:\n      cwe: CWE-94\n"
            ));
        } else {
            graph_yaml.push_str(&format!(
                "  - kind: GraphRule\n    id: mem/g{i}\n    concern: security\n    name: graph-rule-{i}\n    languages: [kubernetes]\n    cwe: [CWE-1188]\n    severity: WARNING\n    message: m\n    match:\n      kinds: [K8sContainer]\n      where:\n        - attr: attr_{i}\n          op: eq\n          value: \"true\"\n"
            ));
        }
    }
    let compiled = CompiledRulePack::compile_yaml_documents(&[
        ("code.yaml", &code_yaml),
        ("graph.yaml", &graph_yaml),
    ])
    .unwrap();
    let rpack_bytes = compiled.to_bytes().unwrap();
    drop(compiled);

    let before_rss = read_vm_rss_bytes();
    let loaded = CompiledRulePack::from_bytes(&rpack_bytes).unwrap();
    let _cas = LocalCas::new(TempDir::new("mem").path());
    let _cfg = ScanConfig::default();
    assert_eq!(loaded.compiled_regex_count(), 0);
    if let (Some(before), Some(after)) = (before_rss, read_vm_rss_bytes()) {
        let growth = after.saturating_sub(before);
        assert!(
            growth < 96 * 1024 * 1024,
            "pre-activation RSS growth {growth} bytes exceeded 96 MiB ceiling"
        );
    }
}

#[test]
fn runtime_digest_identical_with_and_without_tests_and_budget_thresholds() {
    let dir_without = TempDir::new("no-tests");
    let dir_with = TempDir::new("with-tests");
    for (name, body) in mixed_rulepack_docs() {
        fs::write(dir_without.path().join(name), body).unwrap();
        fs::write(dir_with.path().join(name), body).unwrap();
    }
    // Companion test fixtures live strictly outside the runtime FRPK v2 bundle.
    fs::write(
        dir_with.path().join("rules.test.go"),
        "package main\n// ok: cap/regex-http\n// ruleid: cap/taint-cmd\n",
    )
    .unwrap();

    let load_rule_yaml_docs = |dir: &std::path::Path| -> Vec<(String, String)> {
        let mut docs = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("yaml") {
                docs.push((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read_to_string(&p).unwrap(),
                ));
            }
        }
        docs.sort();
        docs
    };

    let d1 = load_rule_yaml_docs(dir_without.path());
    let d2 = load_rule_yaml_docs(dir_with.path());
    let refs1: Vec<(&str, &str)> = d1.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let refs2: Vec<(&str, &str)> = d2.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let pack1 = CompiledRulePack::compile_yaml_documents(&refs1).unwrap();
    let pack2 = CompiledRulePack::compile_yaml_documents(&refs2).unwrap();
    let bytes1 = pack1.to_bytes().unwrap();
    let bytes2 = pack2.to_bytes().unwrap();
    assert_eq!(bytes1, bytes2, "runtime .rpack bytes must be bit-identical");

    let digest1 = ContentDigest::hash("fouine.rpack.v2", &[&bytes1]);
    let digest2 = ContentDigest::hash("fouine.rpack.v2", &[&bytes2]);
    assert_eq!(digest1, digest2);

    // Bind identical runtime bytes in SignedPackManifest with vs without optional tests blob.
    let (sk, _) = generate_ed25519_keypair([7u8; 32]);
    let tests_bytes = b"{\"cases\":[{\"id\":\"cap/taint-cmd\"}]}";
    let m_without = build_signed_pack_manifest(
        "1.0.0",
        2,
        "0.1.0",
        &bytes1,
        None,
        "hibou",
        "cap",
        "ghcr.io/hibouhq",
        "k1",
        None,
        1,
        &sk,
    );
    let m_with = build_signed_pack_manifest(
        "1.0.0",
        2,
        "0.1.0",
        &bytes2,
        Some(tests_bytes),
        "hibou",
        "cap",
        "ghcr.io/hibouhq",
        "k1",
        None,
        1,
        &sk,
    );
    assert_eq!(m_without.runtime_sha256, m_with.runtime_sha256);
    assert_eq!(m_without.runtime_sha256, sha256_hex(&bytes1));
    assert!(m_without.tests_sha256.is_none());
    assert_eq!(
        m_with.tests_sha256.as_deref(),
        Some(sha256_hex(tests_bytes).as_str())
    );

    // Measure warm scan medians on the identical runtime artifact.
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("main.go").unwrap(),
        "package main\nfunc f() { _ = \"http://insecure.internal\" }\n".into(),
    );
    let measure = |p: &CompiledRulePack| -> u64 {
        let mut samples = Vec::new();
        for _ in 0..5 {
            #[allow(clippy::disallowed_methods)]
            let t0 = Instant::now();
            let _ = scan_workspace_in_memory(&files, p, &ScanConfig::default());
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        samples.sort_unstable();
        samples[samples.len() / 2]
    };
    let med1 = measure(&pack1);
    let med2 = measure(&pack2);
    let ok_rep = evaluate_runtime_parity_and_budget(&RuntimeParityBudgetInput {
        runtime_digest_without_tests: digest1,
        runtime_digest_with_tests: digest2,
        median_ns_without_tests: med1,
        median_ns_with_tests: med1.saturating_add(med1 / 50), // +2% synthetic sanity check
        baseline_p95_ns: Some(med1),
        candidate_p95_ns: Some(med2),
        baseline_peak_rss_bytes: Some(100 * 1024 * 1024),
        candidate_peak_rss_bytes: Some(104 * 1024 * 1024),
    });
    assert!(ok_rep.digests_identical);
    assert!(ok_rep.within_parity_budget);

    let fail_parity = evaluate_runtime_parity_and_budget(&RuntimeParityBudgetInput {
        runtime_digest_without_tests: digest1,
        runtime_digest_with_tests: digest2,
        median_ns_without_tests: 1_000,
        median_ns_with_tests: 1_060, // +6% > 5% budget
        baseline_p95_ns: Some(1_000),
        candidate_p95_ns: Some(1_150), // +15% > 10% threshold
        baseline_peak_rss_bytes: Some(100),
        candidate_peak_rss_bytes: Some(112), // +12% > 10% threshold
    });
    assert!(!fail_parity.within_parity_budget);
    assert!(fail_parity.investigate_release_regression);
    assert_eq!(fail_parity.diagnostics.len(), 3);
}

#[test]
fn realistic_mixed_pack_size_and_lazy_prefilter_parity() {
    // Non-repetitive mixed rulepack (CST, regex, taint, GraphRule across multiple languages)
    // to compare FRPK v2 compressed bytes-per-rule vs repetitive templates and verify
    // lazy per-language prefilter parity against disable_prefilter=true.
    let verbs = [
        "exec", "query", "parse", "decode", "fetch", "write", "open", "load", "render", "verify",
    ];
    let domains = [
        "auth", "sql", "tls", "crypto", "xml", "yaml", "jwt", "cookie", "path", "cmd",
    ];
    let langs = ["go", "python", "java", "typescript"];
    let mut code_yaml = String::from("rules:\n");
    for i in 0..400 {
        let lang = langs[i % langs.len()];
        let verb = verbs[(i * 3) % verbs.len()];
        let dom = domains[(i * 7) % domains.len()];
        if i % 3 == 0 {
            code_yaml.push_str(&format!(
                "  - id: mix/cst-{dom}-{verb}-{i}\n    languages: [{lang}]\n    message: \"Avoid unchecked {dom} {verb} variant {i}\"\n    severity: WARNING\n    pattern: '{dom}_{verb}_{i}($ARG)'\n    metadata:\n      cwe: CWE-20\n"
            ));
        } else if i % 3 == 1 {
            code_yaml.push_str(&format!(
                "  - id: mix/rx-{dom}-{verb}-{i}\n    languages: [{lang}]\n    message: \"Disallow legacy {dom} {verb} token {i}\"\n    severity: WARNING\n    pattern-regex: '{dom}_{verb}_tok_{i}_[a-f0-9]+'\n    metadata:\n      cwe: CWE-200\n"
            ));
        } else {
            code_yaml.push_str(&format!(
                "  - id: mix/cst-kw-{dom}-{verb}-{i}\n    languages: [{lang}]\n    message: \"Review {dom} {verb} call {i}\"\n    severity: INFO\n    concern: maintainability\n    pattern: 'legacy_{dom}_{verb}_{i}($X, $Y)'\n"
            ));
        }
    }
    let compiled = CompiledRulePack::compile_yaml_documents(&[("mix.yaml", &code_yaml)]).unwrap();
    let rpack_bytes = compiled.to_bytes().unwrap();
    assert!(
        rpack_bytes.len() > 2_000,
        "realistic mixed pack must carry meaningful metadata ({} bytes)",
        rpack_bytes.len()
    );

    let loaded = CompiledRulePack::from_bytes(&rpack_bytes).unwrap();
    assert_eq!(loaded.compiled_regex_count(), 0);
    let go_src = "package main\nfunc f(x string) {\n    auth_exec_0(x)\n    _ = \"path_parse_tok_4_deadbeef\"\n}\n";
    let mut files = DetMap::new();
    files.insert(RepoPath::new("main.go").unwrap(), go_src.into());
    let filtered = scan_workspace_in_memory(&files, &loaded, &ScanConfig::default());
    // Go has 33 regex rules (below RegexBucket's 64-entry gate threshold); Python/Java/TS stay lazy.
    assert!(
        loaded.compiled_regex_count() <= 33,
        "only Go bucket regexes should compile, got {}",
        loaded.compiled_regex_count()
    );
    let unfiltered = scan_workspace_in_memory(
        &files,
        &loaded,
        &ScanConfig {
            debug_disable_prefilter: true,
            ..ScanConfig::default()
        },
    );
    assert_eq!(filtered.findings, unfiltered.findings);
    assert!(
        filtered
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "mix/cst-auth-exec-0")
    );
    assert!(
        filtered
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "mix/rx-path-parse-4")
    );
}
