#![forbid(unsafe_code)]

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use fouine_cache::sha256_hex;
use fouine_core::DetMap;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fouine-adr014-e2e-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fouine_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fouine")
}

#[test]
fn fouine_yaml_ignores_expiry_repo_rules_and_managed_multi_target_e2e() {
    let ws = temp_dir("config-managed");
    fs::create_dir_all(ws.join("mod_a")).unwrap();
    fs::create_dir_all(ws.join("mod_b")).unwrap();
    fs::create_dir_all(ws.join("ignored")).unwrap();
    fs::create_dir_all(ws.join(".fouine/rules")).unwrap();

    // Vulnerable SQLi in mod_a (H-JAVA-001) + custom rule trigger in mod_b + excluded file in ignored/
    fs::write(
        ws.join("mod_a/App.java"),
        r#"@RestController
public class App {
    @GetMapping("/a")
    public void run(@RequestParam String id) {
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        ws.join("mod_b/Helper.java"),
        r#"public class Helper {
    public void danger() {
        corpLegacyDanger("secret");
    }
}
"#,
    )
    .unwrap();
    fs::write(
        ws.join("ignored/Skip.java"),
        r#"@RestController
public class Skip {
    @GetMapping("/s")
    public void run(@RequestParam String id) {
        stmt.executeQuery("SELECT * FROM skip WHERE id = " + id);
    }
}
"#,
    )
    .unwrap();

    // Additive repo-local rule under `.fouine/rules/` (un-slashed ID auto-prefixed to `local/CORP01`)
    // plus a colliding rule that cannot overwrite official `H-JAVA-001`.
    fs::write(
        ws.join(".fouine/rules/corp.yaml"),
        r#"rules:
  - id: CORP01
    languages: [java]
    severity: ERROR
    message: Forbidden corpLegacyDanger call
    metadata:
      cwe: CWE-676
    pattern: corpLegacyDanger($X)
"#,
    )
    .unwrap();

    // Repo `.fouine.yaml` excluding `ignored/**` and ignoring H-JAVA-001 until 2026-12-31
    fs::write(
        ws.join(".fouine.yaml"),
        r#"apiVersion: fouine.hibou.dev/v1
kind: Config

rules:
  default: true

scan:
  excludePaths:
    - "ignored/**"

ignore:
  - id: H-JAVA-001
    reason: "temporarily accepted while migrating to PreparedStatement"
    paths: ["mod_a/**"]
    expires: "2026-12-31"
"#,
    )
    .unwrap();

    // 1. Standalone scan BEFORE expiry: H-JAVA-001 is externally suppressed, `local/CORP01` fires, `ignored/` skipped!
    let sarif_standalone = ws.join("standalone.sarif");
    let out1 = Command::new(fouine_bin())
        .args([
            "scan",
            ws.to_str().unwrap(),
            "--reference-date",
            "2026-12-08",
            "--sarif-output",
            sarif_standalone.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "standalone scan failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let doc1: serde_json::Value =
        serde_json::from_slice(&fs::read(&sarif_standalone).unwrap()).unwrap();
    let results1 = doc1["runs"][0]["results"].as_array().unwrap();
    assert!(
        !results1.iter().any(
            |r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .contains("ignored/")
        ),
        "ignored/** must be excluded by .fouine.yaml"
    );
    let fj089_1 = results1
        .iter()
        .find(|r| r["ruleId"] == "H-JAVA-001")
        .expect("H-JAVA-001 emitted in SARIF even when ignored");
    assert_eq!(fj089_1["suppressions"][0]["kind"], "external");
    assert_eq!(
        fj089_1["suppressions"][0]["justification"],
        "temporarily accepted while migrating to PreparedStatement"
    );
    assert!(
        results1.iter().any(|r| r["ruleId"] == "local/CORP01"),
        "repo-local rule must auto-prefix to local/CORP01"
    );
    assert_eq!(
        doc1["runs"][0]["properties"]["hibouCoverage"]["excludedPaths"][0],
        "ignored/**"
    );

    // 2. Standalone scan AFTER expiry (`2027-01-01`): H-JAVA-001 suppression expires automatically!
    let sarif_expired = ws.join("expired.sarif");
    let out2 = Command::new(fouine_bin())
        .args([
            "scan",
            ws.to_str().unwrap(),
            "--reference-date",
            "2027-01-01",
            "--sarif-output",
            sarif_expired.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let doc2: serde_json::Value =
        serde_json::from_slice(&fs::read(&sarif_expired).unwrap()).unwrap();
    let fj089_2 = doc2["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "H-JAVA-001")
        .unwrap();
    assert!(
        fj089_2.get("suppressions").is_none(),
        "expired ignore entry must no longer suppress H-JAVA-001"
    );

    // 3. Hibou `--managed` mode with multi-target `-- mod_a mod_b` + `--exclude=ignored/**`:
    //    ignores `.fouine.yaml`'s `ignore:` (H-JAVA-001 stays active!) and emits `fouine.info.managed_config_ignored` at level `note`!
    let sarif_managed = ws.join("managed.sarif");
    let out3 = Command::new(fouine_bin())
        .current_dir(&ws)
        .args([
            "scan",
            "--managed",
            "--rpack",
            "embedded",
            "--exclude=ignored/**",
            "--sarif-output",
            sarif_managed.to_str().unwrap(),
            "--",
            "mod_a",
            "mod_b",
        ])
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "managed scan failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let doc3: serde_json::Value =
        serde_json::from_slice(&fs::read(&sarif_managed).unwrap()).unwrap();
    assert_eq!(
        doc3["runs"][0]["properties"]["hibouCoverage"]["effectiveScope"],
        "partial"
    );
    assert!(String::from_utf8_lossy(&out3.stderr).contains("incomplete workspace coverage"));
    let fj089_3 = doc3["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "H-JAVA-001")
        .unwrap();
    assert!(
        fj089_3.get("suppressions").is_none(),
        "--managed must ignore repo .fouine.yaml `ignore:` by default"
    );
    let notifs3 = doc3["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert!(
        notifs3.iter().any(|n| {
            n["descriptor"]["id"] == "fouine.info.managed_config_ignored" && n["level"] == "note"
        }),
        "--managed must emit fouine.info.managed_config_ignored at level=note"
    );
    assert_eq!(
        doc3["runs"][0]["tool"]["driver"]["properties"]["rulepacks"][0]["ref"],
        "embedded"
    );

    // 4. Single subdirectory target inside an enclosing workspace keeps repo-relative paths
    //    and reports partial scope with `targetPaths: ["mod_a"]`.
    let sarif_sub = ws.join("subtarget.sarif");
    let out4 = Command::new(fouine_bin())
        .current_dir(&ws)
        .args([
            "scan",
            "--no-cache",
            "--sarif-output",
            sarif_sub.to_str().unwrap(),
            "mod_a",
        ])
        .output()
        .unwrap();
    assert!(
        out4.status.success(),
        "single subtarget scan failed: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let doc4: serde_json::Value = serde_json::from_slice(&fs::read(&sarif_sub).unwrap()).unwrap();
    let cov4 = &doc4["runs"][0]["properties"]["hibouCoverage"];
    assert_eq!(cov4["effectiveScope"], "partial");
    assert_eq!(cov4["targetPaths"], serde_json::json!(["mod_a"]));
    let results4 = doc4["runs"][0]["results"].as_array().unwrap();
    assert!(!results4.is_empty());
    assert!(results4.iter().all(|r| {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .is_some_and(|u| u.starts_with("mod_a/"))
    }));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn oci_push_upgrade_major_minor_pull_diff_impact_and_show_e2e() {
    // Spin up a local OCI Distribution v2 mock server (`POST /blobs/uploads/`, `PUT/GET /manifests/:tag`, `:index`).
    let blobs: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
    let manifests: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let b_srv = Arc::clone(&blobs);
    let m_srv = Arc::clone(&manifests);
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(hend) = header_end
                    && req_buf.len() >= hend + content_len
                {
                    break;
                }
            }
            let Some(hend) = header_end else { continue };
            let hdr_str = String::from_utf8_lossy(&req_buf[..hend - 4]).to_string();
            let body = req_buf[hend..hend + content_len].to_vec();
            let mut first = hdr_str.lines().next().unwrap_or("").split_whitespace();
            let method = first.next().unwrap_or("");
            let target = first.next().unwrap_or("");

            if method == "POST" && target.contains("/blobs/uploads/") {
                let repo = target
                    .trim_start_matches("/v2/")
                    .split("/blobs/uploads/")
                    .next()
                    .unwrap_or("acme/rules");
                let resp = format!(
                    "HTTP/1.1 202 Accepted\r\nLocation: /v2/{repo}/blobs/uploads/1\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if method == "PUT" && target.contains("/blobs/uploads/") {
                if let Some(dig) = target.split("digest=sha256:").nth(1) {
                    b_srv.lock().unwrap().insert(dig.to_string(), body);
                }
                let _ = stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
            } else if method == "PUT" && target.contains("/manifests/") {
                let repo_and_tag = target.trim_start_matches("/v2/");
                let (repo, tag) = repo_and_tag.split_once("/manifests/").unwrap_or(("", ""));
                let sha = sha256_hex(&body);
                let mut guard = m_srv.lock().unwrap();
                guard.insert(format!("{repo}:{tag}"), body.clone());
                guard.insert(format!("{repo}:sha256:{sha}"), body);
                let _ = stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
            } else if method == "GET" && target.contains("/manifests/") {
                let repo_and_tag = target.trim_start_matches("/v2/");
                let (repo, tag) = repo_and_tag.split_once("/manifests/").unwrap_or(("", ""));
                if let Some(data) = m_srv.lock().unwrap().get(&format!("{repo}:{tag}")).cloned() {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&data);
                } else {
                    let _ =
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            } else if method == "GET" && target.contains("/blobs/sha256:") {
                let dig = target.rsplit("sha256:").next().unwrap_or("");
                if let Some(data) = b_srv.lock().unwrap().get(dig).cloned() {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&data);
                } else {
                    let _ =
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            }
        }
    });

    let ws = temp_dir("oci-e2e");
    let src_v1 = ws.join("pack-v1");
    let src_v11 = ws.join("pack-v11");
    let src_v2 = ws.join("pack-v2");
    let repo_dir = ws.join("repo");
    let rpack_cache = ws.join("rpack-cache");
    let cas_dir = ws.join("fpack-cas");
    fs::create_dir_all(&src_v1).unwrap();
    fs::create_dir_all(&src_v11).unwrap();
    fs::create_dir_all(&src_v2).unwrap();
    fs::create_dir_all(repo_dir.join("src")).unwrap();

    fs::write(
        repo_dir.join("src/Demo.java"),
        "public class Demo {\n  void f() {\n    legacyCall(1);\n    brandNewSink(2);\n  }\n}\n",
    )
    .unwrap();

    // v1.0.0: 1 rule (`acme/R001`)
    fs::write(
        src_v1.join("acme.yaml"),
        "rules:\n  - id: R001\n    languages: [java]\n    severity: WARNING\n    message: legacyCall forbidden\n    metadata:\n      cwe: CWE-676\n    pattern: legacyCall($X)\n",
    )
    .unwrap();
    // v1.1.0: adds `acme/R002` (triggers on `brandNewSink(2)`!)
    fs::write(
        src_v11.join("acme.yaml"),
        "rules:\n  - id: R001\n    languages: [java]\n    severity: WARNING\n    message: legacyCall forbidden\n    metadata:\n      cwe: CWE-676\n    pattern: legacyCall($X)\n  - id: R002\n    languages: [java]\n    severity: ERROR\n    message: brandNewSink forbidden\n    metadata:\n      cwe: CWE-89\n    pattern: brandNewSink($X)\n",
    )
    .unwrap();
    // v2.0.0: keeps `acme/R002` at ERROR, removes `acme/R001`
    fs::write(
        src_v2.join("acme.yaml"),
        "rules:\n  - id: R002\n    languages: [java]\n    severity: ERROR\n    message: brandNewSink forbidden v2\n    metadata:\n      cwe: CWE-89\n    pattern: brandNewSink($X)\n",
    )
    .unwrap();

    let rpack_v1 = ws.join("acme-1.0.0.rpack");
    let rpack_v11 = ws.join("acme-1.1.0.rpack");
    let rpack_v2 = ws.join("acme-2.0.0.rpack");

    for (src, ver, out_file) in [
        (&src_v1, "1.0.0", &rpack_v1),
        (&src_v11, "1.1.0", &rpack_v11),
        (&src_v2, "2.0.0", &rpack_v2),
    ] {
        let comp = Command::new(fouine_bin())
            .args([
                "rules",
                "compile",
                src.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--namespace",
                "acme",
                "--bundle-version",
                ver,
            ])
            .output()
            .unwrap();
        assert!(
            comp.status.success(),
            "compile failed: {}",
            String::from_utf8_lossy(&comp.stderr)
        );

        let push = Command::new(fouine_bin())
            .args([
                "rules",
                "push",
                &format!("http://{addr}/acme/rules:{ver}"),
                out_file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            push.status.success(),
            "push failed: {}",
            String::from_utf8_lossy(&push.stderr)
        );
    }

    // 1. Offline `fouine rules diff -p --impact` between v1.0.0 and v1.1.0!
    let diff_out = Command::new(fouine_bin())
        .args([
            "rules",
            "diff",
            rpack_v1.to_str().unwrap(),
            rpack_v11.to_str().unwrap(),
            "-p",
            "--impact",
            repo_dir.to_str().unwrap(),
            "--cache-dir",
            cas_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_stdout.contains("+ acme/R002"),
        "diff stdout:\n{diff_stdout}"
    );
    assert!(
        diff_stdout.contains("Codebase impact: +1 introduced, -0 eliminated"),
        "impact diff must show +1 introduced finding:\n{diff_stdout}"
    );
    assert!(
        diff_stdout.contains(r#"+  "id": "acme/R002""#) && !diff_stdout.contains("acme.yaml"),
        "expected source-free compiled definition patch, got {diff_stdout}"
    );

    // 2. Write `.fouine.yaml` pinned to `acme/rules:1.0.0` (with `default: false`) and run `pull`,
    //    then `upgrade --minor --impact`, then `upgrade` (`--major` default)!
    let cfg_path = repo_dir.join(".fouine.yaml");
    fs::write(
        &cfg_path,
        format!(
            "apiVersion: fouine.hibou.dev/v1\nkind: Config\nrules:\n  default: false\n  packs:\n    - http://{addr}/acme/rules:1.0.0\n"
        ),
    )
    .unwrap();

    let pull = Command::new(fouine_bin())
        .args([
            "rules",
            "pull",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--rpack-cache-dir",
            rpack_cache.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pull.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );

    // `--minor` upgrades 1.0.0 -> 1.1.0 (NOT 2.0.0!) and prints codebase impact!
    let up_minor = Command::new(fouine_bin())
        .args([
            "rules",
            "upgrade",
            "--minor",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--rpack-cache-dir",
            rpack_cache.to_str().unwrap(),
            "--cache-dir",
            cas_dir.to_str().unwrap(),
            "--impact",
            repo_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        up_minor.status.success(),
        "upgrade --minor failed: {}",
        String::from_utf8_lossy(&up_minor.stderr)
    );
    let cfg_after_minor = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        cfg_after_minor.contains(&format!("{addr}/acme/rules:1.1.0@sha256:")),
        "expected 1.1.0 pin in .fouine.yaml, got:\n{cfg_after_minor}"
    );

    // Default upgrade (`--major`) upgrades 1.1.0 -> 2.0.0!
    // Re-add `http://` prefix because localhost mock uses plain HTTP:
    fs::write(
        &cfg_path,
        cfg_after_minor.replace(&format!("- {addr}/"), &format!("- http://{addr}/")),
    )
    .unwrap();
    let up_major = Command::new(fouine_bin())
        .args([
            "rules",
            "upgrade",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--rpack-cache-dir",
            rpack_cache.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        up_major.status.success(),
        "upgrade --major failed: {}",
        String::from_utf8_lossy(&up_major.stderr)
    );
    let cfg_after_major = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        cfg_after_major.contains(&format!("{addr}/acme/rules:2.0.0@sha256:")),
        "expected 2.0.0 pin in .fouine.yaml, got:\n{cfg_after_major}"
    );

    // 3. Offline scan using the newly pinned 2.0.0 pack from stateless blob cache!
    let scan_2 = Command::new(fouine_bin())
        .args([
            "scan",
            repo_dir.to_str().unwrap(),
            "--rpack-cache-dir",
            rpack_cache.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        scan_2.status.success(),
        "offline scan failed: {}",
        String::from_utf8_lossy(&scan_2.stderr)
    );
    let scan_2_out = String::from_utf8_lossy(&scan_2.stdout);
    assert!(
        scan_2_out.contains("acme/R002"),
        "scan stdout:\n{scan_2_out}"
    );
    assert!(!scan_2_out.contains("acme/R001"), "R001 removed in v2.0.0");

    // 4. `fouine rules show H-JAVA-001` prints the compiled rule including its concern.
    let show = Command::new(fouine_bin())
        .args(["rules", "show", "H-JAVA-001"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(show_out.contains(r#""concern": "security""#));
    assert!(show_out.contains("sql-injection") && show_out.contains("CWE-89"));

    // 5. Namespace anti-spoofing check: pushing acme/R002 under `mallory/evil` must fail pull!
    let push_evil = Command::new(fouine_bin())
        .args([
            "rules",
            "push",
            &format!("http://{addr}/mallory/evil:1.0.0"),
            rpack_v2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(push_evil.status.success());
    let pull_evil = Command::new(fouine_bin())
        .args([
            "rules",
            "pull",
            &format!("http://{addr}/mallory/evil:1.0.0"),
            "--rpack-cache-dir",
            rpack_cache.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !pull_evil.status.success(),
        "mallory/evil shipping acme/R002 must be rejected by <owner>/ anti-spoofing check"
    );
    assert!(String::from_utf8_lossy(&pull_evil.stderr).contains("E_RULE_NAMESPACE_MISMATCH"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn managed_scan_excludes_only_rust_test_items_when_requested() {
    let ws = temp_dir("rust-test-scope");
    let source = format!(
        "use std::sync::Mutex;\n\
         #[cfg(test)] mod fixture {{\n\
         fn test_lock() {{ let mu = Mutex::new(0); let _guard = mu.lock().unwrap(); }}\n\
         const DEMO: &str = \"{}{}\";\n\
         }}\n\
         fn live_lock() {{ let mu = Mutex::new(0); let _guard = mu.lock().unwrap(); }}\n",
        "hibou_pat_", "9Kx2mQp8Zt4Lv1WnR6Yb3Dc5Ef7Hj2Mn4Pq6"
    );
    fs::write(ws.join("lib.rs"), source).unwrap();
    let scan = |flags: &[&str]| {
        let sarif = ws.join("out.sarif");
        let output = Command::new(fouine_bin())
            .args(["scan", "--managed", "--no-cache", "--sarif-output"])
            .arg(&sarif)
            .args(flags)
            .arg(&ws)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&fs::read(sarif).unwrap()).unwrap();
        report
    };
    let count = |report: &serde_json::Value, rule: &str| {
        report["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|result| result["ruleId"] == rule)
            .count()
    };
    let full = scan(&[]);
    let scoped = scan(&["--exclude-rust-tests"]);
    assert_eq!(
        full["runs"][0]["properties"]["hibouCoverage"]["effectiveScope"],
        "full"
    );
    assert_eq!(
        scoped["runs"][0]["properties"]["hibouCoverage"]["effectiveScope"],
        "partial"
    );
    assert_eq!(count(&full, "H-RUST-017"), 2);
    assert_eq!(count(&scoped, "H-RUST-017"), 1);
    assert_eq!(count(&full, "H-SEC-001"), 1);
    assert_eq!(count(&scoped, "H-SEC-001"), 0);
    fs::remove_dir_all(ws).unwrap();
}
