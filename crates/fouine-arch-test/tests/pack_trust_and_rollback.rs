use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::thread;

use fouine_cache::oci::{
    FOUINE_RPACK_MEDIA_TYPE, OciRulepackClient, PublisherTrustPolicy, RulepackBlobCache,
    TrustedSigningKey, build_signed_pack_manifest, generate_ed25519_keypair,
    import_offline_rpack_bundle, sha256_hex, verify_signed_pack_manifest,
};
use fouine_core::{DetMap, DetSet, RepoPath};
use fouine_rules::{
    CompiledRulePack, RPACK_FORMAT, SemVer, UpgradeLevel, VersionCandidate, rewrite_config_pins,
    select_upgrade_candidate,
};
use fouine_worker::{ScanConfig, scan_workspace_in_memory};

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

#[test]
fn recompile_refresh_pins_and_rehearse_rollback_with_previous_engine() {
    let dir = TempDir::new("pack-rollback");
    let cache = RulepackBlobCache::new(dir.path().join("rpacks"));

    // v1.0.0 rulepack (compatible with engine >= 0.1.0).
    let v1_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/EBS-001
concern: security
cwe: [CWE-311]
languages: [terraform]
match:
  kinds: [aws_ebs_volume]
  where:
    - attr: encrypted
      op: eq
      value: "false"
"#;
    let pack_v1 = CompiledRulePack::compile_yaml_documents(&[("v1.yaml", v1_yaml)])
        .unwrap()
        .with_bundle_version("1.0.0");
    let v1_bytes = pack_v1.to_bytes().unwrap();
    let (_, v1_sha) = cache.put_blob(&v1_bytes).unwrap();
    assert_eq!(pack_v1.min_engine_version, "0.1.0");

    let initial_cfg = format!(
        "apiVersion: fouine.hibou.dev/v1\nkind: Config\nrules:\n  default: \"ghcr.io/acme/rules:1.0.0@sha256:{v1_sha}\"\n"
    );
    let mut files = DetMap::new();
    files.insert(
        RepoPath::new("infra/main.tf").unwrap(),
        "resource \"aws_ebs_volume\" \"v\" {\n  encrypted = false\n}\nresource \"aws_s3_bucket\" \"b\" {\n  bucket = \"demo\"\n}\n".into(),
    );

    let baseline = scan_workspace_in_memory(
        &files,
        &CompiledRulePack::from_bytes_for_engine(&cache.get_blob(&v1_sha).unwrap(), "0.2.0")
            .unwrap(),
        &ScanConfig {
            engine_version: "0.2.0".into(),
            ..Default::default()
        },
    );
    assert!(
        baseline
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "acme/EBS-001")
    );

    // Recompile v2.0.0 using Terraform companion fact (requires engine >= 0.3.0).
    let s3_yaml = r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: acme/S3-001
concern: security
cwe: [CWE-732]
languages: [terraform]
match:
  kinds: [aws_s3_bucket]
  where:
    - attr: has_public_access_block
      op: eq
      value: "false"
"#;
    let pack_v2 =
        CompiledRulePack::compile_yaml_documents(&[("v1.yaml", v1_yaml), ("s3.yaml", s3_yaml)])
            .unwrap()
            .with_bundle_version("2.0.0");
    assert_eq!(pack_v2.min_engine_version, "0.3.0");
    let v2_bytes = pack_v2.to_bytes().unwrap();
    let (_, v2_sha) = cache.put_blob(&v2_bytes).unwrap();

    let v1_pin = format!("1.0.0@sha256:{v1_sha}");
    let v2_pin = format!("2.0.0@sha256:{v2_sha}");
    let upgraded_cfg = rewrite_config_pins(
        Some(&initial_cfg),
        &[(v1_pin.clone(), v2_pin.clone())],
        None,
    );
    assert!(upgraded_cfg.contains(&v2_pin));

    // Engine 0.3.0 accepts v2.0.0; previous engine 0.2.0 rejects v2.0.0.
    let loaded_v2 = CompiledRulePack::from_bytes_for_engine(&v2_bytes, "0.3.0").unwrap();
    assert_eq!(loaded_v2.rules.len(), 2);
    assert!(CompiledRulePack::from_bytes_for_engine(&v2_bytes, "0.2.0").is_err());

    // Rollback rehearsal: select highest compatible pack for previous engine 0.2.0.
    let candidates = [
        VersionCandidate {
            version: SemVer::parse("1.0.0").unwrap(),
            min_engine_version: SemVer::parse(&pack_v1.min_engine_version).unwrap(),
            format_version: RPACK_FORMAT,
            sha256: v1_sha.clone(),
        },
        VersionCandidate {
            version: SemVer::parse("2.0.0").unwrap(),
            min_engine_version: SemVer::parse(&pack_v2.min_engine_version).unwrap(),
            format_version: RPACK_FORMAT,
            sha256: v2_sha,
        },
    ];
    let selection = select_upgrade_candidate(
        None,
        &candidates,
        SemVer::parse("0.2.0").unwrap(),
        RPACK_FORMAT,
        UpgradeLevel::Major,
    );
    assert_eq!(
        selection.selected.as_ref().unwrap().version,
        SemVer::parse("1.0.0").unwrap()
    );
    let rolled_back_cfg = rewrite_config_pins(Some(&upgraded_cfg), &[(v2_pin, v1_pin)], None);
    assert!(rolled_back_cfg.contains(&v1_sha));

    let rolled_back_pack =
        CompiledRulePack::from_bytes_for_engine(&cache.get_blob(&v1_sha).unwrap(), "0.2.0")
            .unwrap();
    let after_rollback = scan_workspace_in_memory(
        &files,
        &rolled_back_pack,
        &ScanConfig {
            engine_version: "0.2.0".into(),
            ..Default::default()
        },
    );
    assert_eq!(after_rollback.findings, baseline.findings);
}

#[test]
fn signed_manifest_binds_runtime_and_isolated_tests_without_downloading_fixtures_during_scans() {
    let dir = TempDir::new("dual-manifest");
    let cache = RulepackBlobCache::new(dir.path().join("rpacks"));
    let (sk1, pk1) = generate_ed25519_keypair([7u8; 32]);

    let pack = CompiledRulePack::empty().with_bundle_version("1.0.0");
    let runtime_bytes = pack.to_bytes().unwrap();
    let tests_bytes = b"isolated-test-fixtures-bundle".to_vec();
    let tests_sha = sha256_hex(&tests_bytes);

    let manifest = build_signed_pack_manifest(
        "1.0.0",
        RPACK_FORMAT,
        &pack.min_engine_version,
        &runtime_bytes,
        Some(&tests_bytes),
        "acme-sec",
        "acme",
        "ghcr.io",
        "key-1",
        Some("2027-12-31"),
        5,
        &sk1,
    );

    let mut policy = PublisherTrustPolicy {
        allowed_registries: DetSet::from(["ghcr.io".into()]),
        namespace_owners: DetMap::from([("acme".into(), "acme-sec".into())]),
        reference_date: "2026-12-19".into(),
        ..Default::default()
    };
    policy.publisher_keys.insert(
        "acme-sec".into(),
        vec![TrustedSigningKey {
            key_id: "key-1".into(),
            public_key: pk1,
            not_after: Some("2028-01-01".into()),
            revoked: false,
        }],
    );

    // Offline runtime import works without test fixtures.
    let blob_path = import_offline_rpack_bundle(
        &cache,
        &manifest,
        &runtime_bytes,
        None,
        false,
        &policy,
        Some(5),
    )
    .unwrap();
    assert!(blob_path.exists());
    // Test fixture bytes must never be stored in the runtime blob cache.
    assert!(cache.get_blob(&tests_sha).is_err());

    // Isolated verification mode requires and verifies bound test artifact.
    assert!(
        import_offline_rpack_bundle(
            &cache,
            &manifest,
            &runtime_bytes,
            Some(&tests_bytes),
            true,
            &policy,
            Some(5),
        )
        .is_ok()
    );
    assert!(
        verify_signed_pack_manifest(&manifest, &runtime_bytes, None, true, &policy, Some(5))
            .is_err()
    );
    let mut tampered_tests = tests_bytes.clone();
    tampered_tests[0] ^= 0xff;
    assert!(
        verify_signed_pack_manifest(
            &manifest,
            &runtime_bytes,
            Some(&tampered_tests),
            true,
            &policy,
            Some(5),
        )
        .is_err()
    );
    let mut tampered_runtime = runtime_bytes.clone();
    *tampered_runtime.last_mut().unwrap() ^= 0xff;
    assert!(
        verify_signed_pack_manifest(
            &manifest,
            &tampered_runtime,
            Some(&tests_bytes),
            false,
            &policy,
            Some(5),
        )
        .is_err()
    );

    // Mock OCI v2 server serving dual-layer manifest: pull_rpack must never fetch the test layer.
    let oci_manifest =
        manifest.to_oci_manifest(runtime_bytes.len() as u64, Some(tests_bytes.len() as u64));
    assert_eq!(oci_manifest.layers.len(), 2);
    assert_eq!(oci_manifest.layers[0].media_type, FOUINE_RPACK_MEDIA_TYPE);
    let manifest_json = serde_json::to_vec(&oci_manifest).unwrap();
    let runtime_sha = sha256_hex(&runtime_bytes);
    let runtime_blob = runtime_bytes.clone();
    let requested_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let req_log = Arc::clone(&requested_paths);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            req_log.lock().unwrap().push(path.clone());
            let (ctype, body) = if path.contains("/manifests/") {
                ("application/vnd.oci.image.manifest.v1+json", &manifest_json)
            } else if path.contains(&runtime_sha) {
                (FOUINE_RPACK_MEDIA_TYPE, &runtime_blob)
            } else {
                panic!("unexpected fetch of non-runtime artifact: {path}");
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(body);
        }
    });

    let client = OciRulepackClient::new(None);
    let pulled = client
        .pull_rpack(
            &format!("http://{addr}"),
            "acme/rules",
            "1.0.0",
            None,
            None,
            &cache,
        )
        .unwrap();
    server.join().unwrap();
    assert_eq!(pulled.rpack_bytes, runtime_bytes);
    let seen = requested_paths.lock().unwrap();
    assert!(
        !seen.iter().any(|p| p.contains(&tests_sha)),
        "runtime pull must never download isolated test fixtures: {seen:?}"
    );
}

#[test]
fn trust_policy_enforces_publisher_namespace_registry_revocation_expiry_rotation_replay_and_collisions()
 {
    let (sk1, pk1) = generate_ed25519_keypair([1u8; 32]);
    let (sk2, pk2) = generate_ed25519_keypair([2u8; 32]);

    let pack_bytes = CompiledRulePack::empty()
        .with_bundle_version("1.0.0")
        .to_bytes()
        .unwrap();
    let m_k1 = build_signed_pack_manifest(
        "1.0.0",
        RPACK_FORMAT,
        "0.1.0",
        &pack_bytes,
        None,
        "acme-sec",
        "acme",
        "ghcr.io",
        "key-1",
        Some("2027-06-01"),
        10,
        &sk1,
    );
    let m_k2 = build_signed_pack_manifest(
        "1.1.0",
        RPACK_FORMAT,
        "0.1.0",
        &pack_bytes,
        None,
        "acme-sec",
        "acme",
        "ghcr.io",
        "key-2",
        Some("2027-06-01"),
        11,
        &sk2,
    );

    let mut policy = PublisherTrustPolicy {
        allowed_registries: DetSet::from(["ghcr.io".into()]),
        namespace_owners: DetMap::from([("acme".into(), "acme-sec".into())]),
        reference_date: "2026-12-19".into(),
        ..Default::default()
    };
    policy.publisher_keys.insert(
        "acme-sec".into(),
        vec![
            TrustedSigningKey {
                key_id: "key-1".into(),
                public_key: pk1.clone(),
                not_after: Some("2027-06-01".into()),
                revoked: false,
            },
            TrustedSigningKey {
                key_id: "key-2".into(),
                public_key: pk2,
                not_after: Some("2028-06-01".into()),
                revoked: false,
            },
        ],
    );

    // Valid before rotation/revocation.
    assert!(
        verify_signed_pack_manifest(&m_k1, &pack_bytes, None, false, &policy, Some(10)).is_ok()
    );
    // Rotation: key-2 coexists cleanly.
    assert!(
        verify_signed_pack_manifest(&m_k2, &pack_bytes, None, false, &policy, Some(10)).is_ok()
    );

    // Revoke key-1: m_k1 rejected while m_k2 remains trusted.
    policy.revoked_key_ids.insert("key-1".into());
    assert!(
        verify_signed_pack_manifest(&m_k1, &pack_bytes, None, false, &policy, Some(10)).is_err()
    );
    assert!(
        verify_signed_pack_manifest(&m_k2, &pack_bytes, None, false, &policy, Some(10)).is_ok()
    );

    // Untrusted registry rejected.
    let bad_reg = build_signed_pack_manifest(
        "1.1.0",
        RPACK_FORMAT,
        "0.1.0",
        &pack_bytes,
        None,
        "acme-sec",
        "acme",
        "evil.example",
        "key-2",
        Some("2027-06-01"),
        11,
        &sk2,
    );
    assert!(
        verify_signed_pack_manifest(&bad_reg, &pack_bytes, None, false, &policy, Some(10)).is_err()
    );

    // Unauthorized namespace rejected.
    let bad_ns = build_signed_pack_manifest(
        "1.1.0",
        RPACK_FORMAT,
        "0.1.0",
        &pack_bytes,
        None,
        "acme-sec",
        "other-org",
        "ghcr.io",
        "key-2",
        Some("2027-06-01"),
        11,
        &sk2,
    );
    assert!(
        verify_signed_pack_manifest(&bad_ns, &pack_bytes, None, false, &policy, Some(10)).is_err()
    );

    // Snapshot replay rejected.
    assert!(
        verify_signed_pack_manifest(&m_k2, &pack_bytes, None, false, &policy, Some(12)).is_err()
    );

    // Expired manifest & expired key rejected.
    let mut future_policy = policy.clone();
    future_policy.reference_date = "2027-06-02".into();
    assert!(
        verify_signed_pack_manifest(&m_k2, &pack_bytes, None, false, &future_policy, Some(10))
            .is_err()
    );
    let mut expired_key_policy = policy;
    expired_key_policy.revoked_key_ids.clear();
    expired_key_policy
        .publisher_keys
        .get_mut("acme-sec")
        .unwrap()[0]
        .not_after = Some("2026-01-01".into());
    assert!(
        verify_signed_pack_manifest(
            &m_k1,
            &pack_bytes,
            None,
            false,
            &expired_key_policy,
            Some(10)
        )
        .is_err()
    );

    // Ordered stack rule ID collision rejected.
    let rule_src = "rules:\n  - id: acme/DUP\n    languages: [go]\n    metadata: {cwe: CWE-89}\n    pattern: run($X)\n";
    let p1 = CompiledRulePack::compile_yaml_documents(&[("a.yaml", rule_src)]).unwrap();
    let p2 = CompiledRulePack::compile_yaml_documents(&[("b.yaml", rule_src)]).unwrap();
    assert!(p1.merge_packs_strict(&p2).is_err());
}

#[test]
fn pull_rpack_with_policy_enforces_trust_replay_and_skips_test_layer() {
    let dir = TempDir::new("pull-policy");
    let cache = RulepackBlobCache::new(dir.path().join("rpacks"));
    let (sk1, pk1) = generate_ed25519_keypair([9u8; 32]);

    let pack = CompiledRulePack::empty().with_bundle_version("1.2.0");
    let runtime_bytes = pack.to_bytes().unwrap();
    let tests_bytes = b"never-fetched-test-archive".to_vec();
    let tests_sha = sha256_hex(&tests_bytes);
    let runtime_sha = sha256_hex(&runtime_bytes);

    let manifest = build_signed_pack_manifest(
        "1.2.0",
        RPACK_FORMAT,
        &pack.min_engine_version,
        &runtime_bytes,
        Some(&tests_bytes),
        "acme-sec",
        "acme",
        "ghcr.io",
        "k1",
        Some("2027-12-31"),
        7,
        &sk1,
    );
    let oci_manifest =
        manifest.to_oci_manifest(runtime_bytes.len() as u64, Some(tests_bytes.len() as u64));
    let manifest_json = serde_json::to_vec(&oci_manifest).unwrap();

    let requested = Arc::new(Mutex::new(Vec::<String>::new()));
    let req_log = Arc::clone(&requested);
    let rt_blob = runtime_bytes.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // 3 calls: 1 valid + 1 revoked key + 1 snapshot replay = 6 requests max.
        for _ in 0..6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            req_log.lock().unwrap().push(path.clone());
            let (ctype, body) = if path.contains("/manifests/") {
                ("application/vnd.oci.image.manifest.v1+json", &manifest_json)
            } else if path.contains(&runtime_sha) {
                (FOUINE_RPACK_MEDIA_TYPE, &rt_blob)
            } else {
                panic!("unexpected fetch of non-runtime artifact: {path}");
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(body);
        }
    });

    let mut policy = PublisherTrustPolicy {
        allowed_registries: DetSet::from(["ghcr.io".into()]),
        namespace_owners: DetMap::from([("acme".into(), "acme-sec".into())]),
        reference_date: "2026-12-19".into(),
        ..Default::default()
    };
    policy.publisher_keys.insert(
        "acme-sec".into(),
        vec![TrustedSigningKey {
            key_id: "k1".into(),
            public_key: pk1,
            not_after: Some("2028-01-01".into()),
            revoked: false,
        }],
    );

    let client = OciRulepackClient::new(None);
    let base = format!("http://{addr}");
    let pulled = client
        .pull_rpack_with_policy(&base, "acme/rules", "1.2.0", None, &policy, Some(7), &cache)
        .unwrap();
    assert_eq!(pulled.rpack_bytes, runtime_bytes);

    let mut revoked_policy = policy.clone();
    revoked_policy.revoked_key_ids.insert("k1".into());
    assert!(
        client
            .pull_rpack_with_policy(
                &base,
                "acme/rules",
                "1.2.0",
                None,
                &revoked_policy,
                Some(7),
                &cache,
            )
            .is_err()
    );

    assert!(
        client
            .pull_rpack_with_policy(&base, "acme/rules", "1.2.0", None, &policy, Some(8), &cache)
            .is_err()
    );
    server.join().unwrap();
    let seen = requested.lock().unwrap();
    assert!(!seen.iter().any(|p| p.contains(&tests_sha)));
}

#[test]
fn push_signed_rpack_and_pull_with_policy_roundtrip_over_mock_oci() {
    let dir = TempDir::new("push-pull-signed");
    let cache = RulepackBlobCache::new(dir.path().join("rpacks"));
    let (sk, pk) = generate_ed25519_keypair([42u8; 32]);
    let pack = CompiledRulePack::empty().with_bundle_version("2.1.0");
    let rt = pack.to_bytes().unwrap();
    let tests = b"isolated-fixtures-payload".to_vec();
    let tests_sha = sha256_hex(&tests);

    let manifest = build_signed_pack_manifest(
        "2.1.0",
        RPACK_FORMAT,
        &pack.min_engine_version,
        &rt,
        Some(&tests),
        "acme-pub",
        "acme",
        "127.0.0.1",
        "k2026",
        Some("2028-01-01"),
        3,
        &sk,
    );

    let store: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
    let store_srv = Arc::clone(&store);
    let requested = Arc::new(Mutex::new(Vec::<String>::new()));
    let req_srv = Arc::clone(&requested);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        // Enough accepts for upload (3 blobs + manifest + index get/put) + pull (manifest + rt blob).
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = vec![0u8; 65536];
            let mut total = 0;
            loop {
                let n = stream.read(&mut buf[total..]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
                if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(&buf[..hdr_end]);
                    let clen = hdr
                        .lines()
                        .find_map(|l| {
                            let lower = l.to_ascii_lowercase();
                            lower
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if total >= hdr_end + 4 + clen {
                        break;
                    }
                }
            }
            if total == 0 {
                continue;
            }
            let hdr_end = buf[..total]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or(total);
            let hdr = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
            let body = if hdr_end + 4 <= total {
                buf[hdr_end + 4..total].to_vec()
            } else {
                Vec::new()
            };
            let first = hdr.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("").to_string();
            req_srv.lock().unwrap().push(format!("{method} {path}"));
            if method == "POST" && path.contains("/blobs/uploads/") {
                let resp = "HTTP/1.1 202 Accepted\r\nLocation: /v2/acme/rules/blobs/uploads/1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else if method == "PUT" {
                let key = path
                    .split_once("digest=sha256:")
                    .map(|(_, d)| format!("blob:{d}"))
                    .unwrap_or_else(|| format!("manifest:{path}"));
                store_srv.lock().unwrap().insert(key, body);
                let resp = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else if method == "GET" {
                let key = path
                    .split_once("/blobs/sha256:")
                    .map(|(_, d)| format!("blob:{d}"))
                    .unwrap_or_else(|| format!("manifest:{path}"));
                if let Some(data) = store_srv.lock().unwrap().get(&key).cloned() {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&data);
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        }
    });

    let client = OciRulepackClient::new(None);
    let base = format!("http://{addr}");
    for (version, fixture) in [
        ("2.1.0", None),
        ("2.1.0", Some(b"wrong".as_slice())),
        ("2.1.1", Some(tests.as_slice())),
    ] {
        assert!(
            client
                .push_signed_rpack(&base, "acme/rules", version, &manifest, &rt, fixture)
                .is_err()
        );
    }
    assert!(requested.lock().unwrap().is_empty());
    let pushed_sha = client
        .push_signed_rpack(&base, "acme/rules", "2.1.0", &manifest, &rt, Some(&tests))
        .unwrap();
    assert_eq!(pushed_sha.len(), 64);

    let mut policy = PublisherTrustPolicy {
        allowed_registries: DetSet::from(["127.0.0.1".into()]),
        namespace_owners: DetMap::from([("acme".into(), "acme-pub".into())]),
        reference_date: "2026-12-19".into(),
        ..Default::default()
    };
    policy.publisher_keys.insert(
        "acme-pub".into(),
        vec![TrustedSigningKey {
            key_id: "k2026".into(),
            public_key: pk,
            not_after: Some("2028-01-01".into()),
            revoked: false,
        }],
    );
    let pulled = client
        .pull_rpack_with_policy(&base, "acme/rules", "2.1.0", None, &policy, Some(3), &cache)
        .unwrap();
    assert_eq!(pulled.rpack_bytes, rt);
    // Drop client/stream and close server loop cleanly via one dummy connect.
    drop(std::net::TcpStream::connect(addr));
    let _ = srv;
    let seen = requested.lock().unwrap();
    assert!(
        !seen
            .iter()
            .any(|r| r.starts_with("GET ") && r.contains(&tests_sha))
    );
}
