use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fouine_cache::oci::{CatalogPackEntry, RulepackCatalogSnapshot, generate_ed25519_keypair};
use fouine_core::{DetMap, RepoPath};
use fouine_lsp::LspServerState;
use fouine_rules::CompiledRulePack;
use fouine_taint::Concern;
use fouine_worker::{ScanConfig, scan_workspace_in_memory};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fouine-{prefix}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn concerns_secondary_tags_forged_rejection_fingerprint_stability_and_labels() {
    // Reject concern array, repeated keys, and reserved/forged security tags.
    for bad in [
        "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: acme/BAD-1\nconcern: [security, reliability]\nlanguages: [kubernetes]\nmatch: {kinds: [Pod]}\n",
        "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: acme/BAD-2\nconcern: reliability\nconcern: performance\nlanguages: [kubernetes]\nmatch: {kinds: [Pod]}\n",
        "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: acme/BAD-3\nconcern: reliability\ntags: [security]\nlanguages: [kubernetes]\nmatch: {kinds: [Pod]}\n",
        "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: acme/BAD-4\nconcern: performance\ntags: [secret]\nlanguages: [kubernetes]\nmatch: {kinds: [Pod]}\n",
        "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: acme/BAD-5\nconcern: maintainability\ntags: [vulnerability]\nlanguages: [kubernetes]\nmatch: {kinds: [Pod]}\n",
    ] {
        assert!(
            CompiledRulePack::compile_yaml_documents(&[("bad.yaml", bad)]).is_err(),
            "expected rejection for:\n{bad}"
        );
    }

    // Rich & plain label snapshots match ADR-020 §1 exactly.
    assert_eq!(Concern::Security.label(true), "🛡️ Security");
    assert_eq!(Concern::Reliability.label(true), "🔧 Reliability");
    assert_eq!(Concern::Performance.label(true), "⚡ Performance");
    assert_eq!(Concern::Maintainability.label(true), "🧹 Maintainability");
    assert_eq!(Concern::Security.label(false), "Security");
    assert_eq!(Concern::Reliability.label(false), "Reliability");
    assert_eq!(Concern::Performance.label(false), "Performance");
    assert_eq!(Concern::Maintainability.label(false), "Maintainability");
    assert_eq!(Concern::Unclassified.label(true), "Unclassified");

    // Adding a secondary tag does not change finding fingerprint or primary concern count.
    let base_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/RETRY-001
name: unbounded-retry
concern: reliability
languages: [kubernetes]
severity: WARNING
message: "Retry policy unbounded"
match:
  kinds: [Pod]
  where:
    - attr: hostNetwork
      op: eq
      value: "false"
"#;
    let tagged_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/RETRY-001
name: unbounded-retry
concern: reliability
tags: [performance, retries]
languages: [kubernetes]
severity: WARNING
message: "Retry policy unbounded"
match:
  kinds: [Pod]
  where:
    - attr: hostNetwork
      op: eq
      value: "false"
"#;
    let p_base = CompiledRulePack::compile_yaml_documents(&[("r.yaml", base_yaml)]).unwrap();
    let p_tagged = CompiledRulePack::compile_yaml_documents(&[("r.yaml", tagged_yaml)]).unwrap();
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("k8s/pod.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n".into(),
    );
    let out_base = scan_workspace_in_memory(&files, &p_base, &ScanConfig::default());
    let out_tagged = scan_workspace_in_memory(&files, &p_tagged, &ScanConfig::default());
    assert_eq!(out_base.findings.len(), 1);
    assert_eq!(out_tagged.findings.len(), 1);
    assert_eq!(
        out_base.findings[0].match_based_id,
        out_tagged.findings[0].match_based_id
    );
    let sarif_json: serde_json::Value = serde_json::to_value(&out_tagged.sarif).unwrap();
    let rule_props = &sarif_json["runs"][0]["tool"]["driver"]["rules"][0]["properties"];
    assert_eq!(rule_props["fouineConcern"], "reliability");
    assert_eq!(
        rule_props["fouineTags"],
        serde_json::json!(["performance", "retries"])
    );
    // Secondary tag `performance` must NOT appear in SARIF security/primary `tags`.
    assert!(
        !rule_props["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "performance")
    );
}

#[test]
fn lsp_panel_supports_tag_search_legacy_category_and_hidden_blockers() {
    let pack = CompiledRulePack::compile_yaml_documents(&[
        (
            "rel.yaml",
            r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/REL-TAG
name: retry-tagged
concern: reliability
tags: [performance, retries]
languages: [kubernetes]
severity: WARNING
message: "Unbounded retry"
match:
  kinds: [Pod]
"#,
        ),
        (
            "sec.yaml",
            r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/SEC-BLOCK
name: priv-blocker
concern: security
cwe: [CWE-250]
languages: [kubernetes]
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
    ])
    .unwrap();
    let mut ide = LspServerState::new("file:///repo", None);
    ide.pack = pack;
    let pod_yaml = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n    securityContext:\n      privileged: true\n";
    let pod_path = RepoPath::new("k8s/pod.yaml").unwrap();
    let _ = ide.did_open_or_change(pod_path.clone(), pod_yaml.to_string());
    let _ = ide.did_save(&pod_path);

    let by_tag = ide.panel_findings_json(None, Some("type:iac tag:performance"));
    assert_eq!(by_tag["findings"].as_array().unwrap().len(), 1);
    assert_eq!(by_tag["findings"][0]["ruleId"], "acme/REL-TAG");
    assert_eq!(by_tag["findings"][0]["concern"], "reliability");
    assert_eq!(by_tag["totalCount"], 2);
    assert_eq!(by_tag["hiddenBlockerCount"], 1);
    assert_eq!(by_tag["concernCounts"]["reliability"], 1);
    assert_eq!(by_tag["concernCounts"]["security"], 1);

    // concern:performance must NOT match the reliability rule tagged performance.
    let by_concern = ide.panel_findings_json(None, Some("concern:performance"));
    assert_eq!(by_concern["findings"].as_array().unwrap().len(), 0);
    assert_eq!(by_concern["totalCount"], 2);
    assert_eq!(by_concern["hiddenBlockerCount"], 1);

    // Legacy category:iac query keeps working.
    let by_legacy = ide.panel_findings_json(None, Some("category:iac"));
    assert_eq!(by_legacy["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn signed_compressed_catalog_offline_search_and_quota_exhaustion_fallback() {
    let (sk, pk_hex) = generate_ed25519_keypair([17u8; 32]);
    let vk = fouine_cache::parse_ed25519_public_key(&pk_hex).unwrap();

    let mut snap = RulepackCatalogSnapshot {
        snapshot_epoch: 5,
        published_at: "2026-12-19".into(),
        expires_at: "2027-12-31".into(),
        key_id: "catalog-1".into(),
        entries: vec![
            CatalogPackEntry {
                namespace: "acme".into(),
                name: "k8s-perf".into(),
                version: "1.0.0".into(),
                oci_ref: "ghcr.io/acme/k8s-perf:1.0.0".into(),
                manifest_sha256: "a".repeat(64),
                min_engine_version: "0.1.0".into(),
                license: "Apache-2.0".into(),
                languages: vec!["kubernetes".into()],
                concerns: vec!["performance".into()],
                description: "Kubernetes performance hints".into(),
                rule_count: 12,
            },
            CatalogPackEntry {
                namespace: "acme".into(),
                name: "go-sec".into(),
                version: "2.0.0".into(),
                oci_ref: "ghcr.io/acme/go-sec:2.0.0".into(),
                manifest_sha256: "b".repeat(64),
                min_engine_version: "0.1.0".into(),
                license: "MIT".into(),
                languages: vec!["go".into()],
                concerns: vec!["security".into()],
                description: "Go security rules".into(),
                rule_count: 25,
            },
        ],
        signature: String::new(),
    };
    snap.sign(&sk);
    let zst = snap.to_zst_bytes().unwrap();

    let loaded = RulepackCatalogSnapshot::from_zst_bytes(&zst).unwrap();
    loaded.verify(&vk, "2026-12-19", Some(5)).unwrap();
    assert_eq!(
        loaded
            .search("k8s", Some("kubernetes"), Some("performance"))
            .len(),
        1
    );
    assert!(loaded.search("k8s", Some("go"), None).is_empty());

    // Tampered candidate falls back cleanly to last trusted snapshot (quota/corrupt outage).
    let mut bad = zst.clone();
    *bad.last_mut().unwrap() ^= 0xff;
    let recovered = RulepackCatalogSnapshot::select_trusted_snapshot(
        Some(&bad),
        Some(&zst),
        &vk,
        "2026-12-19",
        Some(5),
    )
    .unwrap();
    assert_eq!(recovered.snapshot_epoch, 5);

    // Replay below min_epoch is rejected even on fallback.
    assert!(
        RulepackCatalogSnapshot::select_trusted_snapshot(
            None,
            Some(&zst),
            &vk,
            "2026-12-19",
            Some(6),
        )
        .is_err()
    );

    // Verify temp directory cleanup works cleanly.
    let dir = temp_dir("catalog-clean");
    let _ = fs::remove_dir_all(dir);
}
