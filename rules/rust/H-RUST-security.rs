use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

pub fn test_cases(builder: reqwest::ClientBuilder, validation: &mut Validation, x: u32, archive: &mut ZipArchive<File>) {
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

    // ruleid: H-RUST-018
    let _c1 = CorsLayer::permissive();
    // ruleid: H-RUST-018
    let _c2 = CorsLayer::very_permissive();
    // ok: H-RUST-018
    let _c3 = CorsLayer::new();

    // ruleid: H-RUST-019
    let _s1 = unsafe { CStr::from_ptr(raw_ptr) };
    // ruleid: H-RUST-019
    let _s2 = unsafe { std::ffi::CStr::from_ptr(raw_ptr) };
    // ok: H-RUST-019
    let _s3 = CStr::from_bytes_with_nul(b"ok\0");

    // ruleid: H-RUST-020
    let _sl1 = unsafe { std::slice::from_raw_parts(raw_ptr, len) };
    // ruleid: H-RUST-020
    let _sl2 = unsafe { slice::from_raw_parts_mut(mut_ptr, len) };

    // ruleid: H-RUST-021
    let _b = unsafe { Box::from_raw(mut_ptr) };
    // ok: H-RUST-021
    let _b2 = Box::new(1);

    // ruleid: H-RUST-022
    std::env::set_var("MODE", "prod");
    // ruleid: H-RUST-022
    env::remove_var("MODE");
    // ok: H-RUST-022
    let _v = std::env::var("MODE");

    let entry = archive.by_index(0).unwrap();
    // ruleid: H-RUST-023
    let _out = base.join(entry.name());
    // ok: H-RUST-023
    let _safe_out = base.join("fixed.txt");

    // ruleid: H-RUST-024
    validation.validate_exp = false;
    // ok: H-RUST-024
    validation.validate_exp = true;

    // ruleid: H-RUST-025
    let _cors = cors.send_wildcard();
    // ruleid: H-RUST-025
    let _cors2 = cors.allow_any_origin();
}
