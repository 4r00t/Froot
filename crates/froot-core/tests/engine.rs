use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use froot_core::{
    render_report, CoreError, Engine, EngineConfig, Finding, GraphStore, Impact, Module,
    ModuleContext, ModuleMeta, ModuleRegistry, ModuleResult, Node, OutputFormat, Phase, Severity,
};
use serde_json::json;
use tempfile::tempdir;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

struct CountingModule {
    id: &'static str,
    impact: Impact,
    run_calls: Arc<AtomicUsize>,
    dry_calls: Arc<AtomicUsize>,
}

impl CountingModule {
    fn new(id: &'static str, impact: Impact) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let run_calls = Arc::new(AtomicUsize::new(0));
        let dry_calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                id,
                impact,
                run_calls: run_calls.clone(),
                dry_calls: dry_calls.clone(),
            },
            run_calls,
            dry_calls,
        )
    }
}

#[async_trait]
impl Module for CountingModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: self.id.to_string(),
            summary: "test module".to_string(),
            phase: Phase::Recon,
            impact: self.impact,
            options: vec![],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        self.run_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ModuleResult {
            summary: format!("ran on {}", ctx.target),
            findings: vec![Finding {
                title: "Test finding".to_string(),
                severity: Severity::Info,
                description: "desc".to_string(),
                evidence: Some("ev".to_string()),
            }],
            nodes: vec![Node {
                id: "host:t".to_string(),
                kind: "host".to_string(),
                label: "t".to_string(),
                properties: json!({}),
            }],
            edges: vec![],
            data: json!({"ok": true}),
            suggestions: vec!["next step".to_string()],
            sections: vec![],
        })
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        self.dry_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ModuleResult::summary(format!(
            "would run on {}",
            ctx.target
        )))
    }
}

fn config(dir: &std::path::Path) -> EngineConfig {
    EngineConfig {
        state_dir: dir.to_path_buf(),
        no_audit: false,
        no_graph: false,
        assume_yes: false,
        dry_run: false,
        verbose: false,
    }
}

#[test]
fn registry_lists_registered_modules() {
    let dir = tempdir().unwrap();
    let mut engine = Engine::new(config(dir.path())).unwrap();
    let (module, _, _) = CountingModule::new("test.module", Impact::ReadOnly);
    engine.register(Box::new(module));

    let metas = engine.registry().list();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].id, "test.module");
    assert!(engine.registry().get("test.module").is_some());
    assert!(engine.registry().get("missing").is_none());
}

#[test]
fn read_only_run_updates_graph_and_audit() {
    let dir = tempdir().unwrap();
    let mut engine = Engine::new(config(dir.path())).unwrap();
    let (module, run_calls, dry_calls) = CountingModule::new("test.module", Impact::ReadOnly);
    engine.register(Box::new(module));

    let report = block_on(engine.run("test.module", "app.lab.local")).unwrap();
    assert_eq!(report.module_id, "test.module");
    assert_eq!(report.target, "app.lab.local");
    assert!(!report.dry_run);
    assert_eq!(report.result.summary, "ran on app.lab.local");
    assert_eq!(report.result.findings.len(), 1);
    assert_eq!(run_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dry_calls.load(Ordering::SeqCst), 0);

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    assert_eq!(graph.counts().unwrap(), (1, 0));
    assert!(graph.node("host:t").unwrap().is_some());

    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["module_id"], "test.module");
    assert_eq!(line["status"], "ok");
    assert_eq!(line["findings"], 1);
}

#[test]
fn dry_run_skips_run_and_graph_writes() {
    let dir = tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.dry_run = true;
    let mut engine = Engine::new(cfg).unwrap();
    let (module, run_calls, dry_calls) = CountingModule::new("test.module", Impact::ReadOnly);
    engine.register(Box::new(module));

    let report = block_on(engine.run("test.module", "app.lab.local")).unwrap();
    assert!(report.dry_run);
    assert_eq!(run_calls.load(Ordering::SeqCst), 0);
    assert_eq!(dry_calls.load(Ordering::SeqCst), 1);
    assert_eq!(report.result.summary, "would run on app.lab.local");

    let graph = GraphStore::open(&dir.path().join("graph.db")).unwrap();
    assert_eq!(graph.counts().unwrap(), (0, 0));
    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["dry_run"], true);
}

#[test]
fn state_changing_requires_yes() {
    let dir = tempdir().unwrap();
    let mut engine = Engine::new(config(dir.path())).unwrap();
    let (module, run_calls, _) = CountingModule::new("test.change", Impact::StateChanging);
    engine.register(Box::new(module));

    let err = block_on(engine.run("test.change", "app.lab.local")).unwrap_err();
    assert!(matches!(err, CoreError::ConfirmationRequired { .. }));
    assert_eq!(run_calls.load(Ordering::SeqCst), 0);
    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["status"], "refused");
    assert!(Impact::Destructive.requires_confirmation());
    assert!(!Impact::ReadOnly.requires_confirmation());
}

#[test]
fn state_changing_runs_with_yes() {
    let dir = tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.assume_yes = true;
    let mut engine = Engine::new(cfg).unwrap();
    let (module, run_calls, _) = CountingModule::new("test.change", Impact::StateChanging);
    engine.register(Box::new(module));

    let report = block_on(engine.run("test.change", "app.lab.local")).unwrap();
    assert_eq!(report.result.summary, "ran on app.lab.local");
    assert_eq!(run_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn no_audit_and_no_graph_create_no_state_files() {
    let dir = tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.no_audit = true;
    cfg.no_graph = true;
    let mut engine = Engine::new(cfg).unwrap();
    let (module, _, _) = CountingModule::new("test.module", Impact::ReadOnly);
    engine.register(Box::new(module));

    block_on(engine.run("test.module", "app.lab.local")).unwrap();
    assert!(!dir.path().join("audit.jsonl").exists());
    assert!(!dir.path().join("graph.db").exists());
}

#[test]
fn unknown_module_returns_error() {
    let dir = tempdir().unwrap();
    let engine = Engine::new(config(dir.path())).unwrap();
    let err = block_on(engine.run("nope", "target")).unwrap_err();
    assert!(matches!(err, CoreError::ModuleNotFound(_)));
}

#[test]
fn output_renderers_include_report_details() {
    let dir = tempdir().unwrap();
    let mut engine = Engine::new(config(dir.path())).unwrap();
    let (module, _, _) = CountingModule::new("test.module", Impact::ReadOnly);
    engine.register(Box::new(module));
    let report = block_on(engine.run("test.module", "app.lab.local")).unwrap();

    let json = render_report(&report, OutputFormat::Json).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["module_id"], "test.module");
    assert_eq!(parsed["result"]["findings"][0]["title"], "Test finding");
    assert_eq!(parsed["result"]["suggestions"][0], "next step");

    let text = render_report(&report, OutputFormat::Text).unwrap();
    assert!(text.contains("app.lab.local"));
    assert!(text.contains("ran on app.lab.local"));
    assert!(text.contains("Test finding"));
    assert!(text.contains("Suggestions:"));
    assert!(text.contains("next step"));

    let md = render_report(&report, OutputFormat::Markdown).unwrap();
    assert!(md.contains("# "));
    assert!(md.contains("Test finding"));
    assert!(md.contains("## Suggestions"));
    assert!(md.contains("next step"));

    assert_eq!("json".parse::<OutputFormat>().unwrap(), OutputFormat::Json);
    assert!("bogus".parse::<OutputFormat>().is_err());
}

#[test]
fn registry_can_be_used_directly() {
    let mut registry = ModuleRegistry::new();
    let (module, _, _) = CountingModule::new("test.module", Impact::ReadOnly);
    registry.register(Box::new(module));
    assert_eq!(registry.list().len(), 1);
    assert!(registry.get("test.module").is_some());
}
