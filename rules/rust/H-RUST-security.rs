use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

pub fn test_cases(builder: reqwest::ClientBuilder, validation: &mut Validation, x: u32) {
    // ruleid: H-RUST-006
    let _ = builder.danger_accept_invalid_certs(true);

    // ruleid: H-RUST-007
    let _ = reqwest::Client::builder().danger_accept_invalid_hostnames(true);

    // ruleid: H-RUST-008
    let _: f32 = unsafe { std::mem::transmute(x) };

    // ruleid: H-RUST-009
    let _: u64 = unsafe { std::mem::zeroed() };

    // ruleid: H-RUST-010
    let _: u64 = unsafe { std::mem::uninitialized() };

    // ruleid: H-RUST-011
    let _ = Md5::new();

    // ruleid: H-RUST-012
    let _ = Command::new("sh");
    // ok: H-RUST-012
    let _ = Command::new("/usr/bin/git");

    // ruleid: H-RUST-013
    validation.insecure_disable_signature_validation();

    // ruleid: H-RUST-014
    let _ = Permissions::from_mode(0o777);
    // ok: H-RUST-014
    let _ = Permissions::from_mode(0o600);

    // ruleid: H-RUST-016
    unsafe { vec.set_len(10) };

    // ruleid: H-RUST-017
    let _g = mu.lock().unwrap();
    // ok: H-RUST-017
    let _g2 = mu.lock();
}
