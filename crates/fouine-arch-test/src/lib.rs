#![forbid(unsafe_code)]

//! Architecture & determinism guard helpers (`ADR-002`, `ADR-011 Gate 1`).

use fouine_core::{DetMap, DetSet};

/// Layer classification matching `ADR-002 §1`.
pub fn crate_layer(name: &str) -> Option<u8> {
    match name {
        "fouine-core" | "fouine-ir" => Some(1),
        "fouine-taint" | "fouine-rules" | "fouine-lang-java" | "fouine-lang-go"
        | "fouine-lang-rust" | "fouine-lang-ts" | "fouine-lang-python" | "fouine-iac" => Some(2),
        "fouine-cache" | "fouine-scheduler" | "fouine-sarif" => Some(3),
        "fouine-worker" | "fouine-lsp" | "fouine-bench" | "fouine-cli" | "fouine-arch-test" => {
            Some(4)
        }
        _ => None,
    }
}

/// Validates the strict inward 4-layer crate DAG and domain isolation invariants (`ADR-002`).
pub fn validate_crate_dag(
    deps_by_crate: &DetMap<String, DetSet<String>>,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    for (pkg, deps) in deps_by_crate {
        if pkg == "fouine-arch-test" {
            continue;
        }
        let Some(src_layer) = crate_layer(pkg) else {
            continue;
        };

        for dep in deps {
            if let Some(dst_layer) = crate_layer(dep) {
                // Strictly downward or allowed same-layer edges.
                if dst_layer > src_layer {
                    errors.push(format!(
                        "upward crate import: `{pkg}` (L{src_layer}) depends on `{dep}` (L{dst_layer})"
                    ));
                }
                if pkg == "fouine-core" && dep == "fouine-ir" {
                    errors.push("`fouine-core` must not depend on `fouine-ir`".into());
                }
                if pkg == "fouine-taint" && dep.starts_with("fouine-lang-") {
                    errors.push(format!(
                        "`fouine-taint` must never depend on language crate `{dep}`"
                    ));
                }
                if pkg.starts_with("fouine-lang-")
                    && (dep.starts_with("fouine-lang-") || dep == "fouine-taint")
                {
                    errors.push(format!("language crate `{pkg}` must not depend on `{dep}`"));
                }
                if pkg == "fouine-bench" && dep == "fouine-cache" {
                    errors.push(
                        "`fouine-bench` must remain strictly offline (no `fouine-cache`)".into(),
                    );
                }
            }

            // External crate isolation rules (`ADR-002`, `ADR-012 §5`).
            if pkg == "fouine-taint" && dep.starts_with("tree-sitter") {
                errors.push(format!("`fouine-taint` must never import `{dep}`"));
            }
            if pkg != "fouine-cache" && (dep == "reqwest" || dep == "hyper" || dep == "ureq") {
                errors.push(format!(
                    "only `fouine-cache` may import network crate `{dep}`, found in `{pkg}`"
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Audits Rust source text in deterministic crates (L1, L2, `fouine-sarif`) for banned
/// non-deterministic types/methods (`ADR-002 §3`).
pub fn audit_deterministic_source(file_label: &str, src: &str) -> Result<(), Vec<String>> {
    const BANNED_TOKENS: &[&str] = &[
        "HashMap",
        "HashSet",
        "DefaultHasher",
        "RandomState",
        "SystemTime::now",
        "Instant::now",
        "std::fs::",
        "std::env::var",
    ];
    let mut errors = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for tok in BANNED_TOKENS {
            if trimmed.contains(tok) {
                errors.push(format!(
                    "{file_label}:{}: banned non-deterministic construct `{tok}`",
                    idx + 1
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
