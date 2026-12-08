use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

pub fn test_cases(builder: reqwest::ClientBuilder, validation: &mut Validation, x: u32) {
    // ruleid: FR295
    let _ = builder.danger_accept_invalid_certs(true);

    // ruleid: FR296
    let _ = reqwest::Client::builder().danger_accept_invalid_hostnames(true);

    // ruleid: FR242
    let _: f32 = unsafe { std::mem::transmute(x) };

    // ruleid: FR243
    let _: u64 = unsafe { std::mem::zeroed() };

    // ruleid: FR244
    let _: u64 = unsafe { std::mem::uninitialized() };

    // ruleid: FR328
    let _ = Md5::new();

    // ruleid: FR078s
    let _ = Command::new("sh");
    // ok: FR078s
    let _ = Command::new("/usr/bin/git");

    // ruleid: FR347
    validation.insecure_disable_signature_validation();

    // ruleid: FR276
    let _ = Permissions::from_mode(0o777);
    // ok: FR276
    let _ = Permissions::from_mode(0o600);
}
