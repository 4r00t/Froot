use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use froot_core::GraphStore;
use froot_testkit::NMAP_XML;
use predicates::prelude::*;
use tempfile::tempdir;

fn froot() -> Command {
    Command::cargo_bin("froot").unwrap()
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn fake_nmap(dir: &Path) -> PathBuf {
    let fixture = dir.join("scan.xml");
    fs::write(&fixture, NMAP_XML).unwrap();
    write_script(dir, "fake-nmap", &format!("cat '{}'", fixture.display()))
}

#[test]
fn core_doctor_reports_checks() {
    let dir = tempdir().unwrap();
    froot()
        .args([
            "core",
            "doctor",
            "--state-dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("core doctor"))
        .stdout(predicate::str::contains("state_dir"))
        .stdout(predicate::str::contains("graph"))
        .stdout(predicate::str::contains("registry"))
        .stdout(predicate::str::contains("nmap"));
}

#[test]
fn core_demo_runs_engine_and_writes_state() {
    let dir = tempdir().unwrap();
    let output = froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "core",
            "demo",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["module_id"], "core.demo");
    assert_eq!(report["result"]["findings"][0]["title"], "Demo finding");

    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["module_id"], "core.demo");
    assert_eq!(line["status"], "ok");

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    assert_eq!(graph.counts().unwrap().0, 1);
}

#[test]
fn core_demo_can_disable_state_files() {
    let dir = tempdir().unwrap();
    froot()
        .args([
            "core",
            "demo",
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--no-audit",
            "--no-graph",
        ])
        .assert()
        .success();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn netscan_uses_fake_nmap_and_persists_graph_and_findings() {
    let dir = tempdir().unwrap();
    let work = tempdir().unwrap();
    let nmap = fake_nmap(work.path());

    let output = froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "netscan",
            "10.0.0.5",
            "-sV",
            "-sC",
            "-Pn",
            "-p",
            "22,80,443",
            "--nmap-path",
            nmap.to_str().unwrap(),
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["module_id"], "netscan");
    assert_eq!(report["result"]["data"]["hosts"][0]["address"], "10.0.0.5");
    assert_eq!(
        report["result"]["data"]["hosts"][0]["ports"][1]["service"]["product"],
        "nginx"
    );
    assert!(report["result"]["findings"].as_array().unwrap().is_empty());
    assert_eq!(
        report["result"]["data"]["hosts"][0]["ports"][1]["scripts"][0]["id"],
        "http-title"
    );
    let suggestions = report["result"]["suggestions"].as_array().unwrap();
    assert!(suggestions.iter().any(|value| {
        let text = value.as_str().unwrap_or("");
        text.contains("http://10.0.0.5/") && text.contains("--follow")
    }));
    assert!(suggestions
        .iter()
        .any(|value| value.as_str().unwrap_or("").contains("22/tcp")));

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    let (nodes, edges) = graph.counts().unwrap();
    assert!(nodes >= 5);
    assert!(edges >= 4);
    assert!(graph.node("host:10.0.0.5").unwrap().is_some());

    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["module_id"], "netscan");
    assert_eq!(line["findings"], 0);
}

#[test]
fn netscan_dry_run_does_not_invoke_nmap() {
    let dir = tempdir().unwrap();
    let work = tempdir().unwrap();
    let marker = work.path().join("invoked");
    let script = write_script(
        work.path(),
        "marker-nmap",
        &format!("echo yes > '{}'; cat /dev/null", marker.display()),
    );

    froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--dry-run",
            "netscan",
            "10.0.0.5",
            "-sV",
            "-sC",
            "-Pn",
            "--nmap-path",
            script.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("would run nmap"))
        .stdout(predicate::str::contains("-sV -sC -Pn -- 10.0.0.5"));
    assert!(!marker.exists());

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    assert_eq!(graph.counts().unwrap(), (0, 0));
    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["dry_run"], true);
}

#[test]
fn netscan_missing_nmap_gives_actionable_error() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("no-such-nmap");
    froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "netscan",
            "10.0.0.5",
            "--nmap-path",
            missing.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("install nmap"))
        .stderr(predicate::str::contains("--nmap-path"));
}

#[test]
fn netscan_rejects_nmap_output_flags() {
    let dir = tempdir().unwrap();
    let work = tempdir().unwrap();
    let nmap = fake_nmap(work.path());
    froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "netscan",
            "10.0.0.5",
            "-oX",
            "/tmp/evil.xml",
            "--nmap-path",
            nmap.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("not allowed"));
}

fn spawn_http_server(body: &'static str, headers: &'static str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n\r\n{}",
                body.len(),
                headers,
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://127.0.0.1:{}/", addr.port())
}

#[test]
fn web_headers_runs_against_local_server_and_writes_state() {
    let dir = tempdir().unwrap();
    let base = spawn_http_server(
        "<html><head><title>Lab</title></head><body>ok</body></html>",
        "Content-Type: text/html\r\nServer: nginx/1.25\r\nSet-Cookie: sid=abc; Path=/",
    );

    let output = froot()
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "web",
            "headers",
            &base,
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["module_id"], "web.headers");
    assert_eq!(report["result"]["data"]["status"], 200);
    assert!(!report["result"]["findings"].as_array().unwrap().is_empty());
    assert!(!report["result"]["nodes"].as_array().unwrap().is_empty());

    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["module_id"], "web.headers");
    assert_eq!(line["status"], "ok");

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    assert!(graph.counts().unwrap().0 >= 1);
}

#[test]
fn web_fingerprint_dry_run_sends_no_traffic() {
    let dir = tempdir().unwrap();
    froot()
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

#[test]
fn help_is_structured_and_informative() {
    froot()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("core"))
        .stdout(predicate::str::contains("web"))
        .stdout(predicate::str::contains("netscan"));

    froot()
        .args(["netscan", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage:"))
        .stdout(predicate::str::contains("Examples:"))
        .stdout(predicate::str::contains("Safety:"))
        .stdout(predicate::str::contains("Exit codes:"))
        .stdout(predicate::str::contains("-sV"))
        .stdout(predicate::str::contains("-sC"))
        .stdout(predicate::str::contains("-Pn"))
        .stdout(predicate::str::contains("--follow"));
}
