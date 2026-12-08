use std::{
    collections::BTreeMap,
    fs,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use fouine_cache::{Fpack, LocalCas};
use fouine_core::ContentDigest;

static TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn cli_verifies_a_pack_from_the_local_cas() {
    let root = std::env::temp_dir().join(format!(
        "fouine-cli-test-{}-{}",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut entries = BTreeMap::new();
    entries.insert(
        ContentDigest::hash("fouine.cas.object.v1", &[b"unit facts"]),
        b"unit facts".to_vec(),
    );
    let pack = Fpack::encode(entries).unwrap();
    let digest = LocalCas::new(&root).put_pack(&pack).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fouine"))
        .args([
            "cache",
            "verify",
            "--root",
            root.to_str().unwrap(),
            &digest.to_hex(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("verified 1 entries in pack {digest}\n")
    );
    fs::remove_dir_all(root).unwrap();
}
