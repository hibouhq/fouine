use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fouine_cache::{Fpack, LocalCas};
use fouine_rules::CompiledRulePack;
use fouine_worker::{ScanConfig, scan_directory};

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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_secret(label: &str, bytes: &[u8], secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !contains_bytes(bytes, secret.as_bytes()),
            "raw secret leaked in {label}"
        );
    }
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

#[test]
fn synthetic_secrets_never_leak_through_cache_sarif_notifications_or_ide() {
    let pat_secret = "hibou_pat_9f8e7d6c5b4a3210fedcba9876543210";
    let ghp_secret = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    let env_secret = "hibou_pat_0123456789abcdef0123456789abcdef";
    let tf_secret = "super_secret_tf_db_pass_88421";
    let docker_secret = "docker_env_secret_77319";
    let helm_secret = "helm_values_secret_55901";
    let all_secrets = [
        pat_secret,
        ghp_secret,
        env_secret,
        tf_secret,
        docker_secret,
        helm_secret,
    ];

    let dir = TempDir::new("secret-redaction");
    let cache_dir = dir.path().join(".cache");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(repo_dir.join("infra")).unwrap();
    fs::create_dir_all(repo_dir.join("chart/templates")).unwrap();
    fs::create_dir_all(repo_dir.join("kustomize")).unwrap();

    // Go file with hardcoded secret, taint flow, CST finding, index lookup, and malformed #nosec directive.
    fs::write(
        repo_dir.join("app.go"),
        format!(
            r#"package main
import (
  "crypto/tls"
  "net/http"
  "os/exec"
)
const token = "{pat_secret}" // #nosec H-SEC-999
var tlsCfg = &tls.Config{{InsecureSkipVerify: true}}
func handler(w http.ResponseWriter, r *http.Request) {{
  m := map[string]string{{}}
  _ = m["{pat_secret}"]
  cmd := r.URL.Query().Get("c")
  exec.Command("sh", "-c", cmd + "{pat_secret}").Run()
}}
"#
        ),
    )
    .unwrap();

    // Python file with GitHub PAT secret.
    fs::write(
        repo_dir.join("client.py"),
        format!("TOKEN = \"{ghp_secret}\"\n"),
    )
    .unwrap();

    // .env file with secret.
    fs::write(repo_dir.join(".env"), format!("API_TOKEN={env_secret}\n")).unwrap();

    // Terraform with secret inside insecure resource + unclosed block + missing local module.
    fs::write(
        repo_dir.join("infra/main.tf"),
        format!(
            r#"module "missing" {{
  source = "./{tf_secret}"
}}
resource "aws_ebs_volume" "vol" {{
  encrypted = false
  password = "{tf_secret}"
}}
resource "aws_s3_bucket" "broken" {{
  bucket = "{tf_secret}"
"#
        ),
    )
    .unwrap();
    fs::write(
        repo_dir.join("infra/terraform.tfvars"),
        format!("db_password = \"{tf_secret}\"\n"),
    )
    .unwrap();

    // Dockerfile with secret in ENV instruction.
    fs::write(
        repo_dir.join("Dockerfile"),
        format!("FROM alpine:latest\nENV API_TOKEN={docker_secret}\nUSER root\n"),
    )
    .unwrap();

    // Helm chart with secret in values.yaml and invalid Kustomize overlay.
    fs::write(repo_dir.join("chart/Chart.yaml"), "name: demo\n").unwrap();
    fs::write(
        repo_dir.join("chart/values.yaml"),
        format!("secret: \"{helm_secret}\"\n"),
    )
    .unwrap();
    fs::write(
        repo_dir.join("chart/templates/pod.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: app:1\n    securityContext:\n      privileged: true\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("kustomize/kustomization.yaml"),
        format!(
            "resources:\n- ../{tf_secret}.yaml\npatches:\n- path: ../escape_{tf_secret}.yaml\n"
        ),
    )
    .unwrap();

    let pack = CompiledRulePack::embedded_default();
    let cfg = ScanConfig {
        cache_dir: Some(cache_dir.clone()),
        ..Default::default()
    };

    // 1. Cold + warm cached scan.
    let cold = scan_directory(&repo_dir, &pack, &cfg).unwrap();
    let warm = scan_directory(&repo_dir, &pack, &cfg).unwrap();
    assert_eq!(cold.findings, warm.findings);
    assert!(
        cold.findings
            .iter()
            .any(|f| f.rule_id.as_str().starts_with("H-SEC-")),
        "expected at least one H-SEC-* finding in {:?}",
        cold.findings
    );

    // 2. Check findings, traces, notifications, and SARIF output.
    for (label, out) in [("cold", &cold), ("warm", &warm)] {
        let findings_json = serde_json::to_vec(&out.findings).unwrap();
        assert_no_secret(&format!("{label}.findings"), &findings_json, &all_secrets);
        let notifs_json = serde_json::to_vec(&out.notifications).unwrap();
        assert_no_secret(
            &format!("{label}.notifications"),
            &notifs_json,
            &all_secrets,
        );
        let sarif_json = serde_json::to_vec(&out.sarif).unwrap();
        assert_no_secret(&format!("{label}.sarif"), &sarif_json, &all_secrets);
    }

    // 3. Inspect every file in LocalCas (raw, Fpack-decoded, and zstd-decoded).
    let cas = LocalCas::new(&cache_dir);
    let mut cache_files = Vec::new();
    walk_files(&cache_dir, &mut cache_files);
    assert!(!cache_files.is_empty(), "expected LocalCas cache files");
    for path in cache_files {
        let raw = fs::read(&path).unwrap();
        assert_no_secret(&format!("cache raw {}", path.display()), &raw, &all_secrets);
        if path.extension().and_then(|s| s.to_str()) == Some("fpack") {
            let entries = Fpack::decode(&raw).expect("valid fpack");
            for (digest, payload) in entries {
                assert_no_secret(
                    &format!("cache fpack {}:{digest}", path.display()),
                    &payload,
                    &all_secrets,
                );
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("zst") {
            let decoded = cas
                .read_zst_blob_verified(&path)
                .unwrap_or_else(|| panic!("failed to decode {}", path.display()));
            assert_no_secret(
                &format!("cache zst {}", path.display()),
                &decoded,
                &all_secrets,
            );
        }
    }

    // 4. Replay through LSP (index, open/change, status JSON, panel JSON, diagnostics).
    let mut ide = fouine_lsp::LspServerState::new(
        format!("file://{}", repo_dir.display()),
        Some(cache_dir.clone()),
    );
    let diags = ide.index_workspace_from_disk();
    assert_no_secret(
        "lsp.diags",
        &serde_json::to_vec(&diags).unwrap(),
        &all_secrets,
    );
    assert_no_secret(
        "lsp.last_diagnostics",
        &serde_json::to_vec(&ide.last_diagnostics).unwrap(),
        &all_secrets,
    );
    assert_no_secret(
        "lsp.status",
        &serde_json::to_vec(&ide.local_status_json()).unwrap(),
        &all_secrets,
    );
    assert_no_secret(
        "lsp.panel",
        &serde_json::to_vec(&ide.panel_findings_json(None, None)).unwrap(),
        &all_secrets,
    );
    assert_no_secret(
        "lsp.last_findings",
        &serde_json::to_vec(&ide.last_findings).unwrap(),
        &all_secrets,
    );

    // 5. Re-verify LocalCas AFTER LSP writes to cache_dir (catches unhashed CST normalized_match leaks).
    let mut post_lsp_cache_files = Vec::new();
    walk_files(&cache_dir, &mut post_lsp_cache_files);
    assert!(!post_lsp_cache_files.is_empty());
    for path in post_lsp_cache_files {
        let raw = fs::read(&path).unwrap();
        assert_no_secret(
            &format!("post-lsp cache raw {}", path.display()),
            &raw,
            &all_secrets,
        );
        if path.extension().and_then(|s| s.to_str()) == Some("fpack") {
            let entries = Fpack::decode(&raw).expect("valid fpack");
            for (digest, payload) in entries {
                assert_no_secret(
                    &format!("post-lsp cache fpack {}:{digest}", path.display()),
                    &payload,
                    &all_secrets,
                );
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("zst") {
            let decoded = cas
                .read_zst_blob_verified(&path)
                .unwrap_or_else(|| panic!("failed to decode {}", path.display()));
            assert_no_secret(
                &format!("post-lsp cache zst {}", path.display()),
                &decoded,
                &all_secrets,
            );
        }
    }

    // 6. CLI and LSP must produce identical matchBasedId fingerprints for every finding.
    let mut cli_ids: Vec<_> = cold
        .findings
        .iter()
        .map(|f| {
            (
                f.rule_id.as_str().to_string(),
                f.path.as_str().to_string(),
                f.region.start_line,
                f.match_based_id.clone(),
            )
        })
        .collect();
    let mut lsp_ids: Vec<_> = ide
        .last_findings
        .iter()
        .map(|f| {
            (
                f.rule_id.as_str().to_string(),
                f.path.as_str().to_string(),
                f.region.start_line,
                f.match_based_id.clone(),
            )
        })
        .collect();
    cli_ids.sort();
    lsp_ids.sort();
    assert_eq!(
        cli_ids, lsp_ids,
        "CLI and LSP matchBasedId fingerprints diverged"
    );
}
