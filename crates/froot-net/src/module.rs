use async_trait::async_trait;
use froot_core::{
    CoreError, Edge, Impact, Module, ModuleContext, ModuleMeta, ModuleResult, Node, OptionSpec,
    Phase,
};
use serde_json::json;

use crate::model::ScanResult;
use crate::runner::{build_args, command_preview, run_nmap, NmapOptions};

/// `net.scan`: nmap-backed port and service discovery.
pub struct NetScanModule {
    options: NmapOptions,
}

impl NetScanModule {
    pub fn new(options: NmapOptions) -> Self {
        Self { options }
    }
}

#[async_trait]
impl Module for NetScanModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "net.scan".to_string(),
            summary: "Scan a host for open ports and services using nmap".to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                OptionSpec::new("TARGET", "Host name or IP address to scan", true),
                OptionSpec::new(
                    "--ports <LIST>",
                    "Ports or ranges passed to nmap -p (for example 80,443,8000-8100)",
                    false,
                ),
                OptionSpec::new(
                    "--service",
                    "Enable nmap service/version detection (-sV)",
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
        let scan = run_nmap(&self.options).await.map_err(CoreError::from)?;
        build_module_result(&scan)
    }

    async fn dry_run(&self, _ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(ModuleResult {
            summary: format!("would run nmap: {}", command_preview(&self.options)),
            findings: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            data: json!({
                "command": command_preview(&self.options),
                "args": build_args(&self.options),
            }),
        })
    }
}

fn build_module_result(scan: &ScanResult) -> Result<ModuleResult, CoreError> {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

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
        }
    }

    Ok(ModuleResult {
        summary: format!(
            "Scanned {} host(s): {} open port(s)",
            scan.hosts.len(),
            scan.open_port_count()
        ),
        findings: Vec::new(),
        nodes,
        edges,
        data: serde_json::to_value(scan)?,
    })
}
