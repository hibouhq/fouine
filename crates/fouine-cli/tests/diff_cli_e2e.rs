use std::{fs, path::PathBuf, process::Command};

fn fouine_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fouine")
}

#[test]
fn fouine_diff_json_and_fail_on_exit_codes() {
    let dir = std::env::temp_dir().join(format!("fouine_cli_diff_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@hibou.local"]);
    git(&["config", "user.name", "Hibou Test"]);

    fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&["add", "app.py"]);
    git(&["commit", "-m", "init"]);

    // Clean diff -> exit 0
    let clean = Command::new(fouine_bin())
        .args(["diff", "--no-cache", "--format", "json"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(clean.status.code(), Some(0));
    let clean_json: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(clean_json["changedFiles"], 0);

    // Stage an AWS key -> --fail-on secret exits 1 and emits ChangesResult JSON
    let aws_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    fs::write(
        dir.join("app.py"),
        format!("AWS = \"{aws_key}\"\n"),
    )
    .unwrap();
    git(&["add", "app.py"]);

    let hit = Command::new(fouine_bin())
        .args([
            "diff",
            "--staged",
            "--no-cache",
            "--format",
            "json",
            "--fail-on",
            "secret",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        hit.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&hit.stdout),
        String::from_utf8_lossy(&hit.stderr)
    );
    let hit_json: serde_json::Value = serde_json::from_slice(&hit.stdout).unwrap();
    assert_eq!(hit_json["scope"], "staged");
    assert!(!hit_json["added"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(PathBuf::from(&dir));
}
