use std::fs;
use std::process::Command;

use anyhow::Context;
use async_trait::async_trait;
use froot_core::{
    default_audit_path, default_graph_path, render_report, CoreError, Engine, Finding, GraphStore,
    Impact, Module, ModuleContext, ModuleMeta, ModuleRegistry, ModuleResult, Node, OutputFormat,
    Phase, Severity,
};
use froot_net::{NetScanModule, NmapOptions};
use serde_json::{json, Value};

use crate::opts::GlobalOpts;
use crate::{block_on, emit};

pub fn run_doctor(global: &GlobalOpts) -> anyhow::Result<()> {
    let mut checks: Vec<Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let state_dir = &global.state_dir;

    let mut registry = ModuleRegistry::new();
    registry.register(Box::new(NetScanModule::new(NmapOptions::default())));
    let modules: Vec<String> = registry.list().into_iter().map(|meta| meta.id).collect();
    checks.push(json!({
        "name": "registry",
        "status": "ok",
        "detail": format!("{} module(s): {}", modules.len(), modules.join(", ")),
    }));

    if global.no_audit && global.no_graph {
        checks.push(json!({
            "name": "state_dir",
            "status": "disabled",
            "detail": "auditing and graph disabled",
        }));
        checks.push(json!({"name": "audit", "status": "disabled", "detail": "--no-audit"}));
        checks.push(json!({"name": "graph", "status": "disabled", "detail": "--no-graph"}));
    } else {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("cannot create state dir {}", state_dir.display()))?;
        let probe = state_dir.join(format!(".doctor-probe-{}", std::process::id()));
        fs::write(&probe, b"ok")
            .with_context(|| format!("state dir is not writable: {}", state_dir.display()))?;
        let _ = fs::remove_file(&probe);
        checks.push(json!({
            "name": "state_dir",
            "status": "ok",
            "detail": state_dir.display().to_string(),
        }));

        if global.no_audit {
            checks.push(json!({"name": "audit", "status": "disabled", "detail": "--no-audit"}));
        } else {
            let audit_path = default_audit_path(state_dir);
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&audit_path)
                .with_context(|| format!("audit log is not writable: {}", audit_path.display()))?;
            checks.push(json!({
                "name": "audit",
                "status": "ok",
                "detail": audit_path.display().to_string(),
            }));
        }

        if global.no_graph {
            checks.push(json!({"name": "graph", "status": "disabled", "detail": "--no-graph"}));
        } else {
            let graph_path = default_graph_path(state_dir);
            let graph = GraphStore::open(&graph_path)
                .with_context(|| format!("cannot open graph {}", graph_path.display()))?;
            let (nodes, edges) = graph.counts()?;
            checks.push(json!({
                "name": "graph",
                "status": "ok",
                "detail": format!("{} ({} nodes, {} edges)", graph_path.display(), nodes, edges),
            }));
        }
    }

    match Command::new("nmap").arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or("nmap")
                .trim()
                .to_string();
            checks.push(json!({"name": "nmap", "status": "ok", "detail": version}));
        }
        Ok(output) => {
            let msg = format!(
                "nmap --version failed ({}); netscan may not work",
                output.status
            );
            warnings.push(msg.clone());
            checks.push(json!({"name": "nmap", "status": "warn", "detail": msg}));
        }
        Err(err) => {
            let msg = "nmap not found in PATH; install nmap before running 'netscan'".to_string();
            warnings.push(msg.clone());
            checks.push(
                json!({"name": "nmap", "status": "warn", "detail": format!("{msg} ({err})")}),
            );
        }
    }

    let report = json!({
        "command": "core doctor",
        "ok": true,
        "checks": checks,
        "warnings": warnings,
    });

    let rendered = match global.format {
        OutputFormat::Json => serde_json::to_string_pretty(&report)?,
        OutputFormat::Text => render_doctor_text(&checks, &warnings),
        OutputFormat::Markdown => render_doctor_markdown(&checks, &warnings),
    };
    emit(global, &rendered)
}

fn check_fields(check: &Value) -> (&str, &str, &str) {
    (
        check["name"].as_str().unwrap_or("check"),
        check["status"].as_str().unwrap_or("unknown"),
        check["detail"].as_str().unwrap_or(""),
    )
}

fn render_doctor_text(checks: &[Value], warnings: &[String]) -> String {
    let mut out = String::from("Froot core doctor\n");
    for check in checks {
        let (name, status, detail) = check_fields(check);
        out.push_str(&format!("[{status}] {name}: {detail}\n"));
    }
    if !warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for warning in warnings {
            out.push_str(&format!("  - {warning}\n"));
        }
    }
    out
}

fn render_doctor_markdown(checks: &[Value], warnings: &[String]) -> String {
    let mut out = String::from("# Froot core doctor\n\n");
    for check in checks {
        let (name, status, detail) = check_fields(check);
        out.push_str(&format!("- **{name}** ({status}): {detail}\n"));
    }
    if !warnings.is_empty() {
        out.push_str("\n## Warnings\n\n");
        for warning in warnings {
            out.push_str(&format!("- {warning}\n"));
        }
    }
    out
}

pub struct DemoModule;

#[async_trait]
impl Module for DemoModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "core.demo".to_string(),
            summary: "Built-in sample module used to verify the Froot engine".to_string(),
            phase: Phase::Util,
            impact: Impact::ReadOnly,
            options: Vec::new(),
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(ModuleResult {
            summary: format!("Froot core demo ran successfully for {}", ctx.target),
            findings: vec![Finding {
                title: "Demo finding".to_string(),
                severity: Severity::Info,
                description:
                    "This finding proves the engine, audit log, and graph store are working."
                        .to_string(),
                evidence: Some("core demo".to_string()),
            }],
            nodes: vec![Node {
                id: "demo:core".to_string(),
                kind: "demo".to_string(),
                label: "Froot core demo".to_string(),
                properties: json!({"ok": true}),
            }],
            edges: Vec::new(),
            data: json!({"demo": true}),
            suggestions: Vec::new(),
            sections: Vec::new(),
        })
    }

    async fn dry_run(&self, _ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(ModuleResult::summary("would run built-in core demo module"))
    }
}

pub fn run_demo(global: &GlobalOpts) -> anyhow::Result<()> {
    let mut engine = Engine::new(global.engine_config())?;
    engine.register(Box::new(DemoModule));
    let report = block_on(engine.run("core.demo", "core"))??;
    let rendered = render_report(&report, global.format)?;
    emit(global, &rendered)
}
