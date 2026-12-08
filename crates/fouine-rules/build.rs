#![forbid(unsafe_code)]

use std::{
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

    let mut yaml_files = Vec::new();
    collect_rule_yamls(&rules_root, &rules_root, &mut yaml_files);
    yaml_files.sort_by(|a, b| a.0.cmp(&b.0));

    assert!(
        !yaml_files.is_empty(),
        "ADR-014 build failure: expected first-party YAML rules/models under {}",
        rules_root.display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut generated = String::from("const EMBEDDED_RULE_YAML_DOCS: &[(&str, &str)] = &[\n");
    for (rel, abs_path) in &yaml_files {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        let abs_lit = abs_path.to_str().expect("valid UTF-8 rule path");
        generated.push_str(&format!("    ({rel:?}, include_str!({abs_lit:?})),\n"));
    }
    generated.push_str("];\n");

    fs::write(out_dir.join("embedded_rules_manifest.rs"), generated)
        .expect("write embedded_rules_manifest.rs");
}

fn collect_rule_yamls(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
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
        out.push((rel, path));
    }
}
