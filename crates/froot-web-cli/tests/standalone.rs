use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn froot_web() -> Command {
    Command::cargo_bin("froot-web").unwrap()
}

#[test]
fn standalone_web_binary_help_uses_its_own_name() {
    froot_web()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("froot-web"))
        .stdout(predicate::str::contains("net"));
}

#[test]
fn standalone_web_binary_runs_core_doctor() {
    let dir = tempdir().unwrap();
    froot_web()
        .args([
            "core",
            "doctor",
            "--state-dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("core doctor"));
}

#[test]
fn standalone_web_binary_exposes_web_commands() {
    let dir = tempdir().unwrap();
    froot_web()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--dry-run",
            "web",
            "fingerprint",
            "http://127.0.0.1:1/",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("would fingerprint"));
}
