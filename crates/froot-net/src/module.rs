use std::collections::HashSet;

use async_trait::async_trait;
use froot_core::{
    CoreError, Edge, Finding, Impact, Module, ModuleContext, ModuleMeta, ModuleResult, Node,
    OptionSpec, Phase, ReportLine, ReportSection, Severity,
};
use serde_json::json;

use crate::analysis::{classify_script, classify_service, truncate, Observation};
use crate::follow::{discover_web_targets, probe_web_target, WebProbe, WebTarget};
use crate::model::{Port, ScanResult, Script, Service};
use crate::runner::{build_args, command_preview, run_nmap, validate_args, NmapOptions};

/// `netscan`: nmap-backed port, service, and NSE script discovery.
pub struct NetScanModule {
    options: NmapOptions,
    follow: bool,
}

impl NetScanModule {
    pub fn new(options: NmapOptions) -> Self {
        Self {
            options,
            follow: false,
        }
    }

    /// After scanning, safely probe discovered HTTP/HTTPS services.
    pub fn with_follow(mut self, follow: bool) -> Self {
        self.follow = follow;
        self
    }
}

#[async_trait]
impl Module for NetScanModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "netscan".to_string(),
            summary: "Scan a host with nmap, parse open ports/services/NSE output, and suggest next steps"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                OptionSpec::new("TARGET", "Host name or IP address to scan", true),
                OptionSpec::new(
                    "<NMAP_ARGS>...",
                    "Nmap options passed through verbatim, for example -sV -sC -Pn -p 80,443",
                    false,
                ),
                OptionSpec::new(
                    "--follow",
                    "Safely HTTP-probe discovered HTTP/HTTPS services",
                    false,
                ),
                OptionSpec::new(
                    "--timeout <SECS>",
                    "Abort the scan after this many seconds (default: 300)",
                    false,
                ),
                OptionSpec::new(
                    "--nmap-path <PATH>",
                    "Use a specific nmap binary instead of 'nmap' from PATH",
                    false,
                ),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        validate_args(&self.options.extra_args).map_err(CoreError::from)?;
        let scan = run_nmap(&self.options).await.map_err(CoreError::from)?;
        let targets = discover_web_targets(&scan);
        let probes = if self.follow {
            probe_targets(&targets, self.options.timeout_secs).await
        } else {
            Vec::new()
        };
        Ok(build_module_result(
            &scan,
            &targets,
            &probes,
            &ctx.target,
            &self.options.extra_args,
            ctx.verbose,
        ))
    }

    async fn dry_run(&self, _ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        validate_args(&self.options.extra_args).map_err(CoreError::from)?;
        let mut result = ModuleResult {
            summary: format!("would run nmap: {}", command_preview(&self.options)),
            findings: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            data: json!({
                "command": command_preview(&self.options),
                "args": build_args(&self.options),
            }),
            suggestions: Vec::new(),
            sections: Vec::new(),
        };
        if self.follow {
            result.data["follow"] = json!(true);
        }
        Ok(result)
    }
}

async fn probe_targets(targets: &[WebTarget], timeout_secs: u64) -> Vec<WebProbe> {
    let mut probes = Vec::new();
    for target in targets {
        let probe = match probe_web_target(target, timeout_secs).await {
            Ok(probe) => probe,
            Err(err) => WebProbe {
                url: target.url.clone(),
                status: None,
                server: None,
                content_type: None,
                title: None,
                location: None,
                error: Some(err.to_string()),
            },
        };
        probes.push(probe);
    }
    probes
}

fn push_observation(
    findings: &mut Vec<Finding>,
    suggestions: &mut Vec<String>,
    seen_findings: &mut HashSet<String>,
    seen_suggestions: &mut HashSet<String>,
    observation: Observation,
) {
    if seen_findings.insert(observation.finding.title.clone()) {
        findings.push(observation.finding);
    }
    if let Some(suggestion) = observation.suggestion {
        push_suggestion(suggestions, seen_suggestions, suggestion);
    }
}

fn push_suggestion(suggestions: &mut Vec<String>, seen: &mut HashSet<String>, suggestion: String) {
    if seen.insert(suggestion.clone()) {
        suggestions.push(suggestion);
    }
}

fn build_module_result(
    scan: &ScanResult,
    targets: &[WebTarget],
    probes: &[WebProbe],
    target_label: &str,
    extra_args: &[String],
    verbose: bool,
) -> ModuleResult {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut findings = Vec::new();
    let mut suggestions = Vec::new();
    let mut seen_findings = HashSet::new();
    let mut seen_suggestions = HashSet::new();

    for host in &scan.hosts {
        let host_id = format!("host:{}", host.address);
        nodes.push(Node {
            id: host_id.clone(),
            kind: "host".to_string(),
            label: host.address.clone(),
            properties: json!({
                "address": host.address,
                "hostnames": host.hostnames,
            }),
        });

        for script in &host.scripts {
            if let Some(observation) = classify_script(&host.address, script) {
                push_observation(
                    &mut findings,
                    &mut suggestions,
                    &mut seen_findings,
                    &mut seen_suggestions,
                    observation,
                );
            }
        }

        for port in &host.ports {
            let port_id = format!("port:{}:{}/{}", host.address, port.port, port.protocol);
            nodes.push(Node {
                id: port_id.clone(),
                kind: "port".to_string(),
                label: format!("{}/{}", port.port, port.protocol),
                properties: json!({
                    "port": port.port,
                    "protocol": port.protocol,
                    "state": port.state,
                    "service": port.service,
                    "scripts": port.scripts,
                }),
            });
            edges.push(Edge {
                from: host_id.clone(),
                to: port_id.clone(),
                kind: "has_port".to_string(),
                properties: json!({}),
            });

            if let Some(service) = &port.service {
                if let Some(name) = &service.name {
                    let service_id = format!(
                        "service:{}:{}/{}/{}",
                        host.address, port.port, port.protocol, name
                    );
                    nodes.push(Node {
                        id: service_id.clone(),
                        kind: "service".to_string(),
                        label: service.label(),
                        properties: json!({
                            "name": name,
                            "product": service.product,
                            "version": service.version,
                            "extrainfo": service.extrainfo,
                            "scripts": port.scripts,
                        }),
                    });
                    edges.push(Edge {
                        from: port_id,
                        to: service_id,
                        kind: "runs_service".to_string(),
                        properties: json!({}),
                    });
                }
            }

            if !port.is_open() {
                continue;
            }

            if let Some(observation) = classify_service(host, port) {
                push_observation(
                    &mut findings,
                    &mut suggestions,
                    &mut seen_findings,
                    &mut seen_suggestions,
                    observation,
                );
            }

            let location = port_location(&host.address, port);
            for script in &port.scripts {
                if let Some(observation) = classify_script(&location, script) {
                    push_observation(
                        &mut findings,
                        &mut suggestions,
                        &mut seen_findings,
                        &mut seen_suggestions,
                        observation,
                    );
                }
            }

            let service_name = port
                .service
                .as_ref()
                .and_then(|service| service.name.as_deref())
                .unwrap_or("")
                .to_ascii_lowercase();
            if service_name == "ssh" || port.port == 22 {
                push_suggestion(
                    &mut suggestions,
                    &mut seen_suggestions,
                    format!(
                        "SSH service exposed on {}:{}/{} — review it with your approved credential checks",
                        host.address, port.port, port.protocol
                    ),
                );
            }
        }
    }

    for (index, target) in targets.iter().enumerate() {
        let Some(probe) = probes.get(index) else {
            continue;
        };
        if let Some(error) = &probe.error {
            if seen_findings.insert(format!("HTTP probe failed for {}", target.url)) {
                findings.push(Finding {
                    title: format!("HTTP probe failed for {}", target.url),
                    severity: Severity::Low,
                    description: error.clone(),
                    evidence: None,
                });
            }
            continue;
        }

        let web_id = format!("web:{}", target.url);
        nodes.push(Node {
            id: web_id.clone(),
            kind: "web".to_string(),
            label: target.url.clone(),
            properties: json!(probe),
        });
        let port_id = format!("port:{}:{}/{}", target.host, target.port, target.protocol);
        edges.push(Edge {
            from: port_id,
            to: web_id,
            kind: "exposes_web".to_string(),
            properties: json!({}),
        });

        let mut detail = format!("HTTP {}", probe.status.unwrap_or(0));
        if let Some(title) = &probe.title {
            detail.push_str(&format!(", title: {title}"));
        }
        if let Some(server) = &probe.server {
            detail.push_str(&format!(", server: {server}"));
        }
        push_suggestion(
            &mut suggestions,
            &mut seen_suggestions,
            format!(
                "Review HTTP service at {} ({}) — continue with web checks",
                target.url, detail
            ),
        );
    }

    if !probes.is_empty() {
        // Already probed with --follow; no rerun suggestion needed.
    } else if !targets.is_empty() {
        let urls = targets
            .iter()
            .map(|target| target.url.clone())
            .collect::<Vec<_>>()
            .join(", ");
        let command = rerun_command(target_label, extra_args);
        push_suggestion(
            &mut suggestions,
            &mut seen_suggestions,
            format!(
                "HTTP service(s) discovered at {urls} — rerun '{command}' to probe them safely"
            ),
        );
    }

    let mut ports_section = ReportSection::new("PORTS");
    let mut host_scripts_section = ReportSection::new("HOST SCRIPTS");
    for host in &scan.hosts {
        let mut open_ports: Vec<&Port> = host.ports.iter().filter(|port| port.is_open()).collect();
        open_ports
            .sort_by(|a, b| (a.port, a.protocol.as_str()).cmp(&(b.port, b.protocol.as_str())));

        let mut port_lines = Vec::new();
        for port in open_ports {
            let location = port_location(&host.address, port);
            let mut children: Vec<ReportLine> = port
                .scripts
                .iter()
                .map(|script| {
                    let severity =
                        classify_script(&location, script).map(|obs| obs.finding.severity);
                    script_line(script, verbose, severity)
                })
                .collect();

            if let Some(index) = targets.iter().position(|target| {
                target.host == host.address
                    && target.port == port.port
                    && target.protocol == port.protocol
            }) {
                if let Some(probe) = probes.get(index) {
                    if let Some(error) = &probe.error {
                        children.push(
                            ReportLine::new(format!("HTTP probe failed: {error}"))
                                .with_severity(Severity::Low),
                        );
                    } else {
                        let mut text = format!("HTTP {}", probe.status.unwrap_or(0));
                        let mut details = Vec::new();
                        if let Some(title) = &probe.title {
                            details.push(format!("title: {title}"));
                        }
                        if let Some(server) = &probe.server {
                            details.push(format!("server: {server}"));
                        }
                        if let Some(location) = &probe.location {
                            details.push(format!("location: {location}"));
                        }
                        if !details.is_empty() {
                            text.push_str(" — ");
                            text.push_str(&details.join("; "));
                        }
                        children.push(ReportLine::new(text));
                    }
                }
            }

            let mut line = ReportLine::new(port_line_text(port)).with_children(children);
            if let Some(observation) = classify_service(host, port) {
                line = line.with_severity(observation.finding.severity);
            }
            port_lines.push(line);
        }
        if !port_lines.is_empty() {
            ports_section
                .lines
                .push(ReportLine::new(&host.address).with_children(port_lines));
        }

        let host_script_lines: Vec<ReportLine> = host
            .scripts
            .iter()
            .map(|script| {
                let severity =
                    classify_script(&host.address, script).map(|obs| obs.finding.severity);
                script_line(script, verbose, severity)
            })
            .collect();
        if !host_script_lines.is_empty() {
            host_scripts_section
                .lines
                .push(ReportLine::new(&host.address).with_children(host_script_lines));
        }
    }

    findings.sort_by_key(|finding| std::cmp::Reverse(severity_rank(finding.severity)));

    let mut sections = Vec::new();
    if !ports_section.lines.is_empty() {
        sections.push(ports_section);
    }
    if !host_scripts_section.lines.is_empty() {
        sections.push(host_scripts_section);
    }

    let nse_count: usize = scan
        .hosts
        .iter()
        .map(|host| {
            host.scripts.len()
                + host
                    .ports
                    .iter()
                    .map(|port| port.scripts.len())
                    .sum::<usize>()
        })
        .sum();

    ModuleResult {
        summary: format!(
            "Scanned {} host(s): {} open port(s), {} NSE result(s), {} finding(s)",
            scan.hosts.len(),
            scan.open_port_count(),
            nse_count,
            findings.len()
        ),
        findings,
        nodes,
        edges,
        data: json!({
            "hosts": &scan.hosts,
            "web_probes": probes,
        }),
        suggestions,
        sections,
    }
}

fn port_location(host: &str, port: &Port) -> String {
    format!("{host}:{}/{}", port.port, port.protocol)
}

fn rerun_command(target_label: &str, extra_args: &[String]) -> String {
    let mut command = format!("froot netscan {target_label}");
    for arg in extra_args {
        command.push(' ');
        command.push_str(arg);
    }
    if !extra_args.iter().any(|arg| arg == "--follow") {
        command.push_str(" --follow");
    }
    command
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn port_line_text(port: &Port) -> String {
    let name = port
        .service
        .as_ref()
        .and_then(|service| service.name.as_deref())
        .unwrap_or("unknown");
    let detail = port
        .service
        .as_ref()
        .map(Service::detail)
        .unwrap_or_default();
    if detail.is_empty() {
        format!("{}/{}  {}  {}", port.port, port.protocol, port.state, name)
    } else {
        format!(
            "{}/{}  {}  {}  {}",
            port.port, port.protocol, port.state, name, detail
        )
    }
}

fn script_line(script: &Script, verbose: bool, severity: Option<Severity>) -> ReportLine {
    let lines: Vec<&str> = script
        .output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        let line = ReportLine::new(format!("{}: (no output)", script.id));
        return match severity {
            Some(severity) => line.with_severity(severity),
            None => line,
        };
    }
    let mut text = format!("{}: {}", script.id, truncate(lines[0], 120));
    if !verbose && lines.len() > 1 {
        text.push_str(&format!(" (+{} more lines)", lines.len() - 1));
    }
    let children = if verbose && lines.len() > 1 {
        lines[1..]
            .iter()
            .map(|line| ReportLine::new((*line).to_string()))
            .collect()
    } else {
        Vec::new()
    };
    let line = ReportLine::new(text).with_children(children);
    match severity {
        Some(severity) => line.with_severity(severity),
        None => line,
    }
}
