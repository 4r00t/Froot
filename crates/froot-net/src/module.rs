use async_trait::async_trait;
use froot_core::{
    CoreError, Edge, Finding, Impact, Module, ModuleContext, ModuleMeta, ModuleResult, Node,
    OptionSpec, Phase, Severity,
};
use serde_json::json;

use crate::follow::{discover_web_targets, probe_web_target, WebProbe, WebTarget};
use crate::model::{ScanResult, Script};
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

    async fn run(&self, _ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        validate_args(&self.options.extra_args).map_err(CoreError::from)?;
        let scan = run_nmap(&self.options).await.map_err(CoreError::from)?;
        let mut result = build_module_result(&scan)?;
        if self.follow {
            let targets = discover_web_targets(&scan);
            follow_web_targets(&targets, &mut result, self.options.timeout_secs).await?;
        }
        Ok(result)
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
        };
        if self.follow {
            result.data["follow"] = json!(true);
        }
        Ok(result)
    }
}

fn build_module_result(scan: &ScanResult) -> Result<ModuleResult, CoreError> {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut findings = Vec::new();
    let mut suggestions = Vec::new();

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
            findings.push(script_finding(script, &host.address));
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

            let service_desc = port
                .service
                .as_ref()
                .map(|service| service.label())
                .unwrap_or_else(|| "unknown service".to_string());
            findings.push(Finding {
                title: format!("Open port {}/{}", port.port, port.protocol),
                severity: Severity::Info,
                description: format!(
                    "Host {} has open {}/{} ({})",
                    host.address, port.port, port.protocol, service_desc
                ),
                evidence: Some(format!("{}:{}", host.address, port.port)),
            });

            for script in &port.scripts {
                findings.push(script_finding(
                    script,
                    &format!("{}/{}", port.port, port.protocol),
                ));
            }

            let service_name = port
                .service
                .as_ref()
                .and_then(|service| service.name.as_deref())
                .unwrap_or("")
                .to_ascii_lowercase();
            if service_name == "ssh" || port.port == 22 {
                suggestions.push(format!(
                    "SSH service exposed on {}/{} — review it with your approved credential checks",
                    port.port, port.protocol
                ));
            }
        }
    }

    let targets = discover_web_targets(scan);
    for target in &targets {
        suggestions.push(format!(
            "HTTP service discovered at {} — rerun 'froot netscan {} --follow' to probe it safely",
            target.url, target.host
        ));
    }

    Ok(ModuleResult {
        summary: format!(
            "Scanned {} host(s): {} open port(s), {} finding(s)",
            scan.hosts.len(),
            scan.open_port_count(),
            findings.len()
        ),
        findings,
        nodes,
        edges,
        data: json!({ "hosts": &scan.hosts }),
        suggestions,
    })
}

fn script_finding(script: &Script, scope: &str) -> Finding {
    let output = script.output.trim();
    let description = if output.is_empty() {
        format!("NSE script '{}' returned no output", script.id)
    } else {
        format!("NSE script '{}' output: {}", script.id, output)
    };
    Finding {
        title: format!("NSE {} on {}", script.id, scope),
        severity: Severity::Info,
        description,
        evidence: if output.is_empty() {
            None
        } else {
            Some(output.to_string())
        },
    }
}

async fn follow_web_targets(
    targets: &[WebTarget],
    result: &mut ModuleResult,
    timeout_secs: u64,
) -> Result<(), CoreError> {
    if targets.is_empty() {
        return Ok(());
    }
    let mut probe_values = Vec::new();
    for target in targets {
        match probe_web_target(target, timeout_secs).await {
            Ok(probe) => {
                let status = probe.status.unwrap_or(0);
                let mut description = format!("HTTP {} response from {}", status, target.url);
                if let Some(server) = &probe.server {
                    description.push_str(&format!("; server: {server}"));
                }
                if let Some(title) = &probe.title {
                    description.push_str(&format!("; title: {title}"));
                }
                if let Some(location) = &probe.location {
                    description.push_str(&format!("; redirects to: {location}"));
                }
                result.findings.push(Finding {
                    title: format!("HTTP {} on {}", status, target.url),
                    severity: Severity::Info,
                    description,
                    evidence: probe.title.clone().or_else(|| probe.server.clone()),
                });

                let web_id = format!("web:{}", target.url);
                result.nodes.push(Node {
                    id: web_id.clone(),
                    kind: "web".to_string(),
                    label: target.url.clone(),
                    properties: json!(probe),
                });
                let port_id = format!("port:{}:{}/{}", target.host, target.port, target.protocol);
                result.edges.push(Edge {
                    from: port_id,
                    to: web_id,
                    kind: "exposes_web".to_string(),
                    properties: json!({}),
                });
                probe_values.push(serde_json::to_value(&probe)?);
            }
            Err(err) => {
                result.findings.push(Finding {
                    title: format!("HTTP probe failed for {}", target.url),
                    severity: Severity::Low,
                    description: err.to_string(),
                    evidence: None,
                });
                let probe = WebProbe {
                    url: target.url.clone(),
                    status: None,
                    server: None,
                    content_type: None,
                    title: None,
                    location: None,
                    error: Some(err.to_string()),
                };
                probe_values.push(serde_json::to_value(&probe)?);
            }
        }
    }
    if let Some(data) = result.data.as_object_mut() {
        data.insert("web_probes".to_string(), json!(probe_values));
    }
    Ok(())
}
