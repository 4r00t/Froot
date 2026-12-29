use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use froot_core::{Module, ModuleContext, ModuleResult};
use froot_net::{
    build_args, command_preview, parse_nmap_xml, run_nmap, NetError, NetScanModule, NmapOptions,
};
use froot_testkit::NMAP_XML;
use tempfile::tempdir;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn options(target: &str) -> NmapOptions {
    NmapOptions {
        target: target.to_string(),
        ports: None,
        service_detection: false,
        timeout_secs: 30,
        nmap_path: None,
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn fake_nmap_cat(dir: &Path) -> PathBuf {
    let fixture = dir.join("scan.xml");
    fs::write(&fixture, NMAP_XML).unwrap();
    write_script(
        dir,
        "fake-nmap",
        &format!("cat '{}'", fixture.display()),
    )
}

#[test]
fn parses_nmap_xml_fixture() {
    let scan = parse_nmap_xml(NMAP_XML).unwrap();
    assert_eq!(scan.hosts.len(), 1);
    let host = &scan.hosts[0];
    assert_eq!(host.address, "10.0.0.5");
    assert_eq!(host.hostnames, vec!["app.lab.local"]);
    assert_eq!(host.ports.len(), 3);

    let http = host.ports.iter().find(|p| p.port == 80).unwrap();
    assert_eq!(http.protocol, "tcp");
    assert_eq!(http.state, "open");
    let service = http.service.as_ref().unwrap();
    assert_eq!(service.name.as_deref(), Some("http"));
    assert_eq!(service.product.as_deref(), Some("nginx"));
    assert_eq!(service.version.as_deref(), Some("1.18.0"));

    let https = host.ports.iter().find(|p| p.port == 443).unwrap();
    assert_eq!(https.state, "filtered");
    assert_eq!(https.service.as_ref().unwrap().name.as_deref(), Some("https"));
}

#[test]
fn rejects_invalid_and_wrong_root_xml() {
    assert!(matches!(parse_nmap_xml("not xml"), Err(NetError::Parse(_))));
    assert!(matches!(
        parse_nmap_xml("<foo/>"),
        Err(NetError::Parse(_))
    ));
}

#[test]
fn builds_expected_nmap_arguments() {
    let basic = options("10.0.0.5");
    assert_eq!(build_args(&basic), vec!["-oX", "-", "--", "10.0.0.5"]);

    let mut detailed = options("app.lab.local");
    detailed.ports = Some("80,443".into());
    detailed.service_detection = true;
    assert_eq!(
        build_args(&detailed),
        vec!["-oX", "-", "-sV", "-p", "80,443", "--", "app.lab.local"]
    );
    assert!(command_preview(&detailed).contains("nmap -oX - -sV -p 80,443 -- app.lab.local"));
}

#[test]
fn run_nmap_reads_fake_nmap_output() {
    let dir = tempdir().unwrap();
    let script = fake_nmap_cat(dir.path());
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);

    let scan = block_on(run_nmap(&opts)).unwrap();
    assert_eq!(scan.hosts.len(), 1);
    assert_eq!(scan.hosts[0].ports.len(), 3);
}

#[test]
fn missing_nmap_reports_helpful_error() {
    let dir = tempdir().unwrap();
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(dir.path().join("missing-nmap"));

    let err = block_on(run_nmap(&opts)).unwrap_err();
    assert!(matches!(err, NetError::NmapNotFound(_)));
    let msg = err.to_string();
    assert!(msg.contains("install nmap"));
    assert!(msg.contains("--nmap-path"));
}

#[test]
fn failed_and_timed_out_nmap_are_reported() {
    let dir = tempdir().unwrap();
    let failing = write_script(dir.path(), "failing-nmap", "echo boom >&2; exit 1");
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(failing);
    let err = block_on(run_nmap(&opts)).unwrap_err();
    assert!(matches!(err, NetError::NmapFailed { .. }));
    assert!(err.to_string().contains("boom"));

    let slow = write_script(dir.path(), "slow-nmap", "sleep 5");
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(slow);
    opts.timeout_secs = 1;
    let err = block_on(run_nmap(&opts)).unwrap_err();
    assert!(matches!(err, NetError::Timeout(1)));
}

#[test]
fn module_dry_run_does_not_invoke_nmap() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("invoked");
    let script = write_script(
        dir.path(),
        "marker-nmap",
        &format!("echo yes > '{}'; cat /dev/null", marker.display()),
    );
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);
    let module = NetScanModule::new(opts);

    assert_eq!(module.meta().id, "net.scan");
    let ctx = ModuleContext {
        target: "10.0.0.5".into(),
        dry_run: true,
        state_dir: dir.path().to_path_buf(),
        verbose: false,
    };
    let result: ModuleResult = block_on(module.dry_run(&ctx)).unwrap();
    assert!(result.summary.contains("would run nmap"));
    assert!(result.summary.contains("-oX"));
    assert!(!marker.exists());
}

#[test]
fn module_run_builds_graph_entities() {
    let dir = tempdir().unwrap();
    let script = fake_nmap_cat(dir.path());
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);
    let module = NetScanModule::new(opts);
    let ctx = ModuleContext {
        target: "10.0.0.5".into(),
        dry_run: false,
        state_dir: dir.path().to_path_buf(),
        verbose: false,
    };

    let result = block_on(module.run(&ctx)).unwrap();
    assert!(result.summary.contains("1 host"));
    assert!(result.summary.contains("2 open"));
    assert!(result.nodes.iter().any(|n| n.id == "host:10.0.0.5"));
    assert!(result
        .nodes
        .iter()
        .any(|n| n.id == "port:10.0.0.5:80/tcp"));
    assert!(result
        .nodes
        .iter()
        .any(|n| n.kind == "service" && n.label.contains("nginx")));
    assert!(result.edges.iter().any(|e| e.kind == "has_port"));
    assert!(result.edges.iter().any(|e| e.kind == "runs_service"));
    assert_eq!(result.data["hosts"][0]["address"], "10.0.0.5");
}
