#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rules_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("rules");

    println!("cargo:rerun-if-changed={}", rules_root.display());

    let mut parsed_docs = Vec::new();
    collect_rule_yamls(&rules_root, &rules_root, &mut parsed_docs);
    parsed_docs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut retired_ids = BTreeSet::new();
    let mut yaml_files = Vec::new();
    for (rel, abs_path, parsed) in parsed_docs {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        if parsed.get("kind").and_then(|v| v.as_str()) == Some("RetiredRules") {
            collect_retired_ids(&rel, &parsed, &mut retired_ids);
            continue;
        }
        yaml_files.push((rel, abs_path, parsed));
    }

    assert!(
        !yaml_files.is_empty(),
        "ADR-014 build failure: expected first-party YAML rules/models under {}",
        rules_root.display()
    );

    validate_embedded_rules(&yaml_files, &retired_ids);

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut generated = String::from("const EMBEDDED_RULE_YAML_DOCS: &[(&str, &str)] = &[\n");
    for (rel, abs_path, _) in &yaml_files {
        let abs_lit = abs_path.to_str().expect("valid UTF-8 rule path");
        generated.push_str(&format!("    ({rel:?}, include_str!({abs_lit:?})),\n"));
    }
    generated.push_str("];\n");

    fs::write(out_dir.join("embedded_rules_manifest.rs"), generated)
        .expect("write embedded_rules_manifest.rs");
}

fn collect_rule_yamls(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, serde_json::Value)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_rule_yamls(root, &path, out);
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "yaml" | "yml") {
            continue;
        }
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        // Skip Kubernetes manifest test fixtures (`*.k8s.yaml`, `Chart.yaml`, `values*.yaml`, `kustomization.yaml`).
        if fname.ends_with(".k8s.yaml")
            || fname == "Chart.yaml"
            || fname.starts_with("values")
            || fname.starts_with("kustomization.")
        {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read rule file {}: {e}", path.display()));
        let parsed: serde_json::Value = serde_saphyr::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid YAML in {}: {e}", path.display()));
        let is_rule_or_model = parsed.get("apiVersion").and_then(|v| v.as_str())
            == Some("fouine.hibou.dev/v1")
            || parsed.get("rules").is_some();
        if !is_rule_or_model {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .expect("under rules/")
            .to_string_lossy()
            .replace('\\', "/");
        out.push((rel, path, parsed));
    }
}

fn collect_retired_ids(rel: &str, parsed: &serde_json::Value, out: &mut BTreeSet<String>) {
    let list = parsed
        .get("retired")
        .or_else(|| parsed.get("rules"))
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("[E_RULE_UNSUPPORTED_OP] {rel}: RetiredRules missing list"));
    for entry in list {
        let id = entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("[E_RULE_INVALID_ID] {rel}: retired entry missing `id`"));
        assert!(
            out.insert(id.to_string()),
            "[E_RULE_DUPLICATE_ID] {rel}: duplicate retired ID `{id}`"
        );
    }
}

fn validate_embedded_rules(
    docs: &[(String, PathBuf, serde_json::Value)],
    retired_ids: &BTreeSet<String>,
) {
    let mut seen_ids = BTreeSet::new();
    let mut seen_names: BTreeSet<(String, String)> = BTreeSet::new();

    for (rel, _, doc) in docs {
        let api_v1 = doc.get("apiVersion").and_then(|v| v.as_str()) == Some("fouine.hibou.dev/v1");
        let kind = doc.get("kind").and_then(|v| v.as_str());
        if api_v1 && kind == Some("TaintModelPack") {
            continue;
        }
        if api_v1 && matches!(kind, Some("SecretRulePack" | "SecretRule")) {
            let items = doc
                .get("rules")
                .and_then(|v| v.as_array())
                .unwrap_or_else(|| panic!("[E_RULE_UNSUPPORTED_OP] {rel}: missing `rules`"));
            for item in items {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("[E_RULE_INVALID_ID] {rel}: missing secret `id`"));
                assert!(
                    !retired_ids.contains(id),
                    "[E_RULE_RETIRED_ID] {rel}: secret rule `{id}` reuses a retired ID"
                );
                assert!(
                    seen_ids.insert(id.to_string()),
                    "[E_RULE_DUPLICATE_ID] {rel}: duplicate secret rule ID `{id}`"
                );
                let domain = parse_hibou_domain(id).unwrap_or_else(|| {
                    panic!("[E_RULE_INVALID_ID] {rel}: secret rule `{id}` must match `H-SEC-<NNN>`")
                });
                assert_eq!(
                    domain, "SEC",
                    "[E_RULE_DOMAIN_MISMATCH] {rel}: secret rule `{id}` must use domain `SEC`"
                );
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| {
                        panic!("[E_RULE_INVALID_NAME] {rel}: secret `{id}` missing `name`")
                    });
                validate_name(rel, id, domain, name);
                let msg = item
                    .get("message")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                assert!(
                    !msg.is_empty(),
                    "[E_RULE_INVALID_NAME] {rel}: official secret rule `{id}` must declare `message`"
                );
                assert!(
                    seen_names.insert(("SEC".into(), name.to_string())),
                    "[E_RULE_DUPLICATE_NAME] {rel}: duplicate secret rule name `{name}`"
                );
            }
            continue;
        }

        let items: Vec<&serde_json::Value> = if api_v1 && kind == Some("RuleSet") {
            doc.get("rules")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().collect())
                .unwrap_or_else(|| panic!("[E_RULE_UNSUPPORTED_OP] {rel}: RuleSet missing `rules`"))
        } else if !api_v1 && let Some(arr) = doc.get("rules").and_then(|v| v.as_array()) {
            arr.iter().collect()
        } else {
            vec![doc]
        };

        for item in items {
            let id = item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("[E_RULE_INVALID_ID] {rel}: rule missing `id`"));
            assert!(
                !retired_ids.contains(id),
                "[E_RULE_RETIRED_ID] {rel}: rule `{id}` reuses a retired ID"
            );
            assert!(
                seen_ids.insert(id.to_string()),
                "[E_RULE_DUPLICATE_ID] {rel}: duplicate rule ID `{id}`"
            );
            assert!(
                matches!(
                    item.get("concern").and_then(|v| v.as_str()),
                    Some("security" | "performance" | "reliability" | "maintainability")
                ),
                "{rel}: {id} needs an explicit primary concern"
            );
            let domain = parse_hibou_domain(id).unwrap_or_else(|| {
                panic!(
                    "[E_RULE_INVALID_ID] {rel}: official rule `{id}` must match `H-<DOMAIN>-<NNN>`"
                )
            });
            assert!(
                is_active_code_or_iac_domain(domain),
                "[E_RULE_INVALID_ID] {rel}: rule `{id}` uses unknown or secret-only domain `{domain}`"
            );
            let langs = collect_langs(item, item.get("kind").and_then(|v| v.as_str()).or(kind));
            assert!(
                domain_matches_langs(domain, &langs),
                "[E_RULE_DOMAIN_MISMATCH] {rel}: rule `{id}` domain `{domain}` mismatches languages {langs:?}"
            );
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    item.get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or(id);
            validate_name(rel, id, domain, name);
            assert!(
                seen_names.insert((domain.to_string(), name.to_string())),
                "[E_RULE_DUPLICATE_NAME] {rel}: duplicate name `{name}` in domain `{domain}`"
            );
        }
    }
}

fn parse_hibou_domain(id: &str) -> Option<&str> {
    let rest = id.strip_prefix("H-")?;
    let (domain, ordinal) = rest.split_once('-')?;
    if !(2..=8).contains(&domain.len()) {
        return None;
    }
    let db = domain.as_bytes();
    if !db[0].is_ascii_uppercase()
        || !db
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    let ob = ordinal.as_bytes();
    if !(3..=4).contains(&ob.len()) || !ob.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if (ob.len() == 3 && ordinal == "000") || (ob.len() == 4 && ob[0] == b'0') {
        return None;
    }
    Some(domain)
}

fn is_active_code_or_iac_domain(domain: &str) -> bool {
    matches!(
        domain,
        "JAVA"
            | "GO"
            | "RUST"
            | "TS"
            | "PY"
            | "CS"
            | "KT"
            | "PHP"
            | "CPP"
            | "RB"
            | "SH"
            | "K8S"
            | "TF"
            | "DOCKER"
            | "CFN"
            | "ARM"
            | "ANS"
            | "OAS"
            | "GHA"
            | "GLCI"
            | "META"
    )
}

fn collect_langs(item: &serde_json::Value, kind: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = item.get("languages").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(s) = v.as_str() {
                let norm = match s.to_ascii_lowercase().as_str() {
                    "java" => "java",
                    "go" | "golang" => "go",
                    "rust" | "rs" => "rust",
                    "ts" | "tsx" | "js" | "jsx" | "typescript" | "javascript" => "ts",
                    "py" | "python" => "python",
                    "cs" | "csharp" | "c#" => "csharp",
                    "kt" | "kts" | "kotlin" => "kotlin",
                    "php" => "php",
                    "c" => "c",
                    "cc" | "cpp" | "cxx" | "c++" => "cpp",
                    "rb" | "ruby" => "ruby",
                    "sh" | "shell" | "bash" | "zsh" | "ksh" | "dash" | "ash" => "shell",
                    "helm" => "helm",
                    "k8s" | "kubernetes" | "yaml" => "kubernetes",
                    "tf" | "terraform" | "hcl" => "terraform",
                    "docker" | "dockerfile" => "dockerfile",
                    _ => "unknown",
                };
                if !out.iter().any(|x| x == norm) {
                    out.push(norm.to_string());
                }
            }
        }
    }
    if out.is_empty() && kind == Some("GraphRule") {
        out.push("kubernetes".into());
        out.push("helm".into());
    }
    out
}

fn domain_matches_langs(domain: &str, langs: &[String]) -> bool {
    if langs.is_empty() {
        return false;
    }
    match domain {
        "JAVA" => langs == ["java"],
        "GO" => langs == ["go"],
        "RUST" => langs == ["rust"],
        "TS" => langs == ["ts"],
        "PY" => langs == ["python"],
        "CS" => langs == ["csharp"],
        "KT" => langs == ["kotlin"],
        "PHP" => langs == ["php"],
        "CPP" => langs.iter().all(|l| l == "cpp" || l == "c"),
        "RB" => langs == ["ruby"],
        "SH" => {
            langs.iter().any(|l| l == "shell")
                && langs
                    .iter()
                    .all(|l| l == "shell" || l == "dockerfile" || l == "kubernetes")
        }
        "K8S" => langs.iter().all(|l| l == "kubernetes" || l == "helm"),
        "TF" | "CFN" | "ARM" => langs == ["terraform"],
        "ANS" | "OAS" | "GHA" | "GLCI" => langs == ["kubernetes"],
        "DOCKER" => langs == ["dockerfile"],
        "META" => !langs.iter().any(|l| l == "unknown"),
        _ => false,
    }
}

fn validate_name(rel: &str, id: &str, domain: &str, name: &str) {
    let b = name.as_bytes();
    let valid_slug = (3..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && !name.contains("--")
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    assert!(
        valid_slug,
        "[E_RULE_INVALID_NAME] {rel}: rule `{id}` has invalid kebab-case name `{name}`"
    );

    let self_prefixes: &[&str] = match domain {
        "JAVA" => &["java-"],
        "GO" => &["go-"],
        "RUST" => &["rust-", "rs-"],
        "TS" => &["ts-", "js-", "typescript-", "javascript-"],
        "PY" => &["py-", "python-"],
        "CS" => &["cs-", "csharp-"],
        "KT" => &["kt-", "kotlin-"],
        "PHP" => &["php-"],
        "CPP" => &["cpp-", "c-"],
        "RB" => &["rb-", "ruby-"],
        "SH" => &["sh-", "shell-", "bash-"],
        "K8S" => &["k8s-", "kubernetes-", "helm-"],
        "CFN" => &["cfn-", "cloudformation-"],
        "ARM" => &["arm-"],
        "ANS" => &["ans-", "ansible-"],
        "OAS" => &["oas-", "openapi-"],
        "GHA" => &["gha-", "github-actions-", "github-workflow-"],
        "GLCI" => &["glci-", "gitlab-", "gitlab-ci-"],
        "TF" => &["tf-", "terraform-", "hcl-"],
        "DOCKER" => &["docker-", "dockerfile-"],
        "SEC" => &["sec-", "secret-", "secrets-"],
        "META" => &["meta-"],
        _ => &[],
    };
    assert!(
        !self_prefixes.iter().any(|p| name.starts_with(p)),
        "[E_RULE_INVALID_NAME] {rel}: rule `{id}` name `{name}` must not repeat `{domain}` prefix"
    );
    if domain == "SEC" {
        assert!(
            !name.starts_with("betterleaks-")
                && !name.starts_with("kingfisher-")
                && !name.starts_with("veles-"),
            "[E_RULE_INVALID_NAME] {rel}: secret rule `{id}` name `{name}` leaks upstream vendor prefix"
        );
    }
    for tok in name.split('-') {
        let is_cwe = tok == "cwe"
            || (tok.starts_with("cwe")
                && tok.len() > 3
                && tok[3..].bytes().all(|ch| ch.is_ascii_digit()));
        assert!(
            !is_cwe
                && !matches!(
                    tok,
                    "cst"
                        | "taint"
                        | "typestate"
                        | "ast"
                        | "flowir"
                        | "searchrule"
                        | "taintrule"
                        | "graphrule"
                ),
            "[E_RULE_INVALID_NAME] {rel}: rule `{id}` name `{name}` embeds forbidden token `{tok}`"
        );
    }
}
