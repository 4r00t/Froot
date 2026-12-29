use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use froot_core::{
    render_report, Impact, Module, ModuleContext, ModuleResult, OutputFormat, RunReport, Severity,
};
use froot_net::{
    build_args, command_preview, discover_web_targets, parse_nmap_xml, run_nmap, validate_args,
    NetError, NetScanModule, NmapOptions,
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
        extra_args: Vec::new(),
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
    write_script(dir, "fake-nmap", &format!("cat '{}'", fixture.display()))
}

fn run_with_xml(xml: &str, verbose: bool, follow: bool) -> ModuleResult {
    let dir = tempdir().unwrap();
    let fixture = dir.path().join("scan.xml");
    fs::write(&fixture, xml).unwrap();
    let script = write_script(
        dir.path(),
        "fake-nmap",
        &format!("cat '{}'", fixture.display()),
    );
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);
    opts.extra_args = vec!["-sV".into(), "-sC".into()];
    let module = NetScanModule::new(opts).with_follow(follow);
    let ctx = ModuleContext {
        target: "10.0.0.5".into(),
        dry_run: false,
        state_dir: dir.path().to_path_buf(),
        verbose,
    };
    block_on(module.run(&ctx)).unwrap()
}

fn text_report(result: ModuleResult) -> String {
    let report = RunReport {
        module_id: "netscan".into(),
        target: "10.0.0.5".into(),
        impact: Impact::ReadOnly,
        dry_run: false,
        result,
    };
    render_report(&report, OutputFormat::Text).unwrap()
}

const RICH_NMAP_XML: &str = r#"<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="25">
        <state state="open"/>
        <service name="smtp" product="Postfix" version="2.5"/>
        <script id="sslv2" output="SSLv2 supported&#10;  ciphers:&#10;    SSL2_RC4_128_WITH_MD5"/>
      </port>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
        <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>
        <script id="ftp-syst" output="STAT: &#10;FTP server status:&#10;     Connected to 10.0.0.5&#10;     Logged in as ftp&#10;End of status"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="netbios-ssn" product="Samba" version="3.0.20"/>
        <script id="smb-security-mode" output="account_used: &lt;blank&gt;&#10;message_signing: disabled (dangerous, but default)"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.2.8"/>
        <script id="http-title" output="Metasploitable2 - Linux"/>
        <script id="http-vuln-cve2006-3392" output="VULNERABLE: WebDAV default configuration"/>
      </port>
      <port protocol="tcp" portid="1524">
        <state state="open"/>
        <service name="bindshell" product="Metasploitable" version="root shell"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="Linux telnetd"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Unix (Samba 3.0.20-Debian)&#10;Computer name: metasploitable&#10;Domain name: localdomain"/>
      <script id="clock-skew" output="mean: 1h14m58s, deviation: 2h30m00s, median: -1s"/>
    </hostscript>
  </host>
</nmaprun>"#;

#[test]
fn parses_nmap_xml_fixture_including_scripts() {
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
    assert_eq!(http.scripts.len(), 1);
    assert_eq!(http.scripts[0].id, "http-title");
    assert_eq!(http.scripts[0].output, "Example App");

    let https = host.ports.iter().find(|p| p.port == 443).unwrap();
    assert_eq!(https.state, "filtered");
    assert_eq!(
        https.service.as_ref().unwrap().name.as_deref(),
        Some("https")
    );

    assert_eq!(host.scripts.len(), 1);
    assert_eq!(host.scripts[0].id, "smb-os-discovery");
}

#[test]
fn rejects_invalid_and_wrong_root_xml() {
    assert!(matches!(parse_nmap_xml("not xml"), Err(NetError::Parse(_))));
    assert!(matches!(parse_nmap_xml("<foo/>"), Err(NetError::Parse(_))));
}

#[test]
fn builds_expected_nmap_arguments_and_passes_through_nmap_syntax() {
    let basic = options("10.0.0.5");
    assert_eq!(build_args(&basic), vec!["-oX", "-", "--", "10.0.0.5"]);

    let mut detailed = options("app.lab.local");
    detailed.extra_args = vec![
        "-sV".into(),
        "-sC".into(),
        "-Pn".into(),
        "-p".into(),
        "80,443".into(),
    ];
    assert_eq!(
        build_args(&detailed),
        vec![
            "-oX",
            "-",
            "-sV",
            "-sC",
            "-Pn",
            "-p",
            "80,443",
            "--",
            "app.lab.local"
        ]
    );
    assert!(
        command_preview(&detailed).contains("nmap -oX - -sV -sC -Pn -p 80,443 -- app.lab.local")
    );
}

#[test]
fn validates_nmap_arguments() {
    assert!(validate_args(&[
        "-sV".into(),
        "-sC".into(),
        "-Pn".into(),
        "-O".into(),
        "--script".into(),
        "vuln".into()
    ])
    .is_ok());

    for bad in ["-oX", "-oN", "-oG", "-oA", "-oS", "--"] {
        let err = validate_args(&[bad.to_string()]).unwrap_err();
        assert!(matches!(err, NetError::InvalidArgs(_)), "bad arg {bad}");
        assert!(err.to_string().contains("not allowed"));
    }
}

#[test]
fn run_nmap_reads_fake_nmap_output() {
    let dir = tempdir().unwrap();
    let script = fake_nmap_cat(dir.path());
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);
    opts.extra_args = vec!["-sV".into(), "-sC".into(), "-Pn".into()];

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
fn module_dry_run_does_not_invoke_nmap_and_shows_nmap_syntax() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("invoked");
    let script = write_script(
        dir.path(),
        "marker-nmap",
        &format!("echo yes > '{}'; cat /dev/null", marker.display()),
    );
    let mut opts = options("10.0.0.5");
    opts.nmap_path = Some(script);
    opts.extra_args = vec!["-sV".into(), "-sC".into(), "-Pn".into()];
    let module = NetScanModule::new(opts);

    assert_eq!(module.meta().id, "netscan");
    let ctx = ModuleContext {
        target: "10.0.0.5".into(),
        dry_run: true,
        state_dir: dir.path().to_path_buf(),
        verbose: false,
    };
    let result: ModuleResult = block_on(module.dry_run(&ctx)).unwrap();
    assert!(result.summary.contains("would run nmap"));
    assert!(result.summary.contains("-sV -sC -Pn -- 10.0.0.5"));
    assert!(!marker.exists());
}

#[test]
fn module_dry_run_rejects_nmap_output_flags() {
    let dir = tempdir().unwrap();
    let mut opts = options("10.0.0.5");
    opts.extra_args = vec!["-oX".into(), "/tmp/evil.xml".into()];
    let module = NetScanModule::new(opts);
    let ctx = ModuleContext {
        target: "10.0.0.5".into(),
        dry_run: true,
        state_dir: dir.path().to_path_buf(),
        verbose: false,
    };
    let err = block_on(module.dry_run(&ctx)).unwrap_err();
    assert!(err.to_string().contains("not allowed"));
}

#[test]
fn module_run_builds_findings_suggestions_and_graph_entities() {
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
    assert!(result.summary.contains("2 NSE"));
    assert!(result.nodes.iter().any(|n| n.id == "host:10.0.0.5"));
    assert!(result.nodes.iter().any(|n| n.id == "port:10.0.0.5:80/tcp"));
    assert!(result
        .nodes
        .iter()
        .any(|n| n.kind == "service" && n.label.contains("nginx")));
    assert!(result.edges.iter().any(|e| e.kind == "has_port"));
    assert!(result.edges.iter().any(|e| e.kind == "runs_service"));

    // Open ports and benign NSE output are observations, not security findings.
    assert!(result.findings.is_empty(), "{:?}", result.findings);
    assert!(result
        .suggestions
        .iter()
        .any(|s| s.contains("http://10.0.0.5/") && s.contains("--follow")));
    assert!(result.suggestions.iter().any(|s| s.contains("22/tcp")));
    assert_eq!(result.data["hosts"][0]["address"], "10.0.0.5");

    let text = text_report(result.clone());
    assert!(text.contains("PORTS:"), "{text}");
    assert!(text.contains("HOST SCRIPTS:"), "{text}");
    assert!(text.contains("http-title: Example App"), "{text}");
    assert!(text.contains("smb-os-discovery: OS: Linux 6.1"), "{text}");
    assert!(text.find("22/tcp").unwrap() < text.find("80/tcp").unwrap());
    assert_eq!(text.matches("Example App").count(), 1, "{text}");
    assert!(!text.contains("NSE http-title"), "{text}");

    let report = RunReport {
        module_id: "netscan".into(),
        target: "10.0.0.5".into(),
        impact: Impact::ReadOnly,
        dry_run: false,
        result,
    };
    let markdown = render_report(&report, OutputFormat::Markdown).unwrap();
    assert!(markdown.contains("## PORTS"), "{markdown}");
    assert!(markdown.contains("http-title: Example App"), "{markdown}");
}

#[test]
fn module_classifies_risky_scripts_and_services_with_severity() {
    let result = run_with_xml(RICH_NMAP_XML, false, false);

    let has = |needle: &str, severity: Severity| {
        result
            .findings
            .iter()
            .any(|f| f.title.contains(needle) && f.severity == severity)
    };
    assert!(
        has("Anonymous FTP", Severity::Medium),
        "{:?}",
        result.findings
    );
    assert!(has("SSLv2", Severity::Medium), "{:?}", result.findings);
    assert!(
        has("SMB message signing", Severity::Medium),
        "{:?}",
        result.findings
    );
    assert!(has("root shell", Severity::High), "{:?}", result.findings);
    assert!(has("VULNERABLE", Severity::High), "{:?}", result.findings);
    assert!(has("Telnet", Severity::Low), "{:?}", result.findings);
    assert!(!result
        .findings
        .iter()
        .any(|f| f.title.contains("http-title")
            || f.title.contains("clock-skew")
            || f.title.contains("smb-os-discovery")));

    assert!(result
        .suggestions
        .iter()
        .any(|s| s.contains("FTP") && !s.contains("--follow")));
    assert!(result.suggestions.iter().any(|s| s.contains("SMB")));
    assert!(
        result
            .suggestions
            .iter()
            .any(|s| s.contains("rerun 'froot netscan 10.0.0.5 -sV -sC --follow'")),
        "{:?}",
        result.suggestions
    );
    assert!(
        result.summary.contains("6 finding(s)"),
        "{}",
        result.summary
    );
    assert!(result.summary.contains("8 NSE"), "{}", result.summary);

    let text = text_report(result);
    assert!(text.contains("[MEDIUM] ftp-anon:"), "{text}");
    assert!(text.contains("[HIGH] 1524/tcp"), "{text}");
    assert!(text.contains("PORTS:"), "{text}");
    // Default output is concise: multiline script bodies are summarized.
    assert!(!text.contains("End of status"), "{text}");
    assert!(text.contains("more lines)"), "{text}");
    assert_eq!(
        text.matches("message_signing: disabled").count(),
        1,
        "{text}"
    );
}

#[test]
fn host_script_findings_use_host_location_without_duplication() {
    let xml = r#"<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.0.0.9" addrtype="ipv4"/>
        <hostscript>
          <script id="smb-security-mode" output="account_used: guest&#10;message_signing: disabled (dangerous, but default)"/>
        </hostscript>
      </host>
    </nmaprun>"#;
    let result = run_with_xml(xml, false, false);
    let finding = result
        .findings
        .iter()
        .find(|f| f.title.contains("SMB message signing"))
        .expect("host SMB finding");
    assert_eq!(
        finding.title, "SMB message signing disabled on 10.0.0.9",
        "{finding:?}"
    );
    assert!(
        !finding.description.contains("10.0.0.9:10.0.0.9"),
        "{finding:?}"
    );
    assert!(result
        .suggestions
        .iter()
        .any(|s| s == "Review SMB signing configuration on 10.0.0.9"));
}

#[test]
fn negated_nse_results_do_not_raise_findings() {
    let xml = r#"<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.0.0.9" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="netbios-ssn" product="Samba" version="4.19"/>
            <script id="smb-security-mode" output="account_used: guest&#10;message_signing: required"/>
          </port>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx"/>
            <script id="sslv2" output="SSLv2 not supported"/>
            <script id="ssl-enum-ciphers" output="NOT VULNERABLE"/>
          </port>
        </ports>
      </host>
    </nmaprun>"#;
    let result = run_with_xml(xml, false, false);
    assert!(
        result.findings.is_empty(),
        "false-positive findings: {:?}",
        result.findings
    );
    assert!(
        result.summary.contains("0 finding(s)"),
        "{}",
        result.summary
    );
}

#[test]
fn verbose_output_shows_full_multiline_nse_output_once() {
    let result = run_with_xml(RICH_NMAP_XML, true, false);
    let text = text_report(result);
    assert!(text.contains("End of status"), "{text}");
    assert_eq!(text.matches("End of status").count(), 1, "{text}");
}

#[test]
fn discovers_web_targets_from_services() {
    let scan = parse_nmap_xml(NMAP_XML).unwrap();
    let targets = discover_web_targets(&scan);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url, "http://10.0.0.5/");
    assert_eq!(targets[0].host, "10.0.0.5");
    assert_eq!(targets[0].port, 80);
    assert!(!targets[0].tls);

    let xml = r#"<nmaprun>
      <host>
        <status state="up"/>
        <address addr="10.0.0.6" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
          <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
        </ports>
      </host>
    </nmaprun>"#;
    let scan = parse_nmap_xml(xml).unwrap();
    let urls: Vec<String> = discover_web_targets(&scan)
        .into_iter()
        .map(|target| target.url)
        .collect();
    assert_eq!(urls, vec!["https://10.0.0.6/", "http://10.0.0.6:8080/"]);
}

#[test]
fn follow_probes_discovered_http_service() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let response = "HTTP/1.1 200 OK\r\nServer: froot-test\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Example App</title></head><body>ok</body></html>";
        stream.write_all(response.as_bytes()).unwrap();
    });

    let dir = tempdir().unwrap();
    let xml = format!(
        r#"<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="{}"><state state="open"/><service name="http"/></port></ports></host></nmaprun>"#,
        addr.port()
    );
    let fixture = dir.path().join("follow.xml");
    fs::write(&fixture, xml).unwrap();
    let script = write_script(
        dir.path(),
        "follow-nmap",
        &format!("cat '{}'", fixture.display()),
    );

    let mut opts = options("127.0.0.1");
    opts.nmap_path = Some(script);
    opts.extra_args = vec!["-sV".into()];
    let module = NetScanModule::new(opts).with_follow(true);
    let ctx = ModuleContext {
        target: "127.0.0.1".into(),
        dry_run: false,
        state_dir: dir.path().to_path_buf(),
        verbose: false,
    };
    let result = block_on(module.run(&ctx)).unwrap();
    server.join().unwrap();

    let url = format!("http://127.0.0.1:{}/", addr.port());
    assert!(result.findings.is_empty(), "{:?}", result.findings);
    assert!(result.nodes.iter().any(|n| n.id == format!("web:{url}")));
    assert!(result.edges.iter().any(|e| e.kind == "exposes_web"));
    assert_eq!(result.data["web_probes"][0]["status"], 200);
    assert_eq!(result.data["web_probes"][0]["title"], "Example App");
    assert!(!result
        .suggestions
        .iter()
        .any(|s| s.contains("--follow") || s.contains("rerun")));
    assert!(result
        .suggestions
        .iter()
        .any(|s| s.contains(&url) && s.contains("Example App")));
    assert!(
        result.summary.contains("0 finding(s)"),
        "{}",
        result.summary
    );

    let text = text_report(result);
    assert!(text.contains("PORTS:"), "{text}");
    assert!(text.contains("HTTP 200"), "{text}");
    assert!(text.contains("froot-test"), "{text}");
    assert!(text.contains("Example App"), "{text}");
}
