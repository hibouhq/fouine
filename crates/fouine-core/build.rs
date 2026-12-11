fn main() {
    println!("cargo:rerun-if-env-changed=FOUINE_VERSION");
    let raw = std::env::var("FOUINE_VERSION").unwrap_or_default();
    let trimmed = raw.trim().trim_start_matches('v');
    let version = if trimmed.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        trimmed
    };
    println!("cargo:rustc-env=FOUINE_ENGINE_VERSION={version}");
}
