use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::audit::{default_audit_path, AuditBus, AuditRecord};
use crate::error::CoreError;
use crate::graph::{default_graph_path, GraphStore};
use crate::model::Impact;
use crate::module::{Module, ModuleContext, ModuleResult};
use crate::registry::ModuleRegistry;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub state_dir: PathBuf,
    pub no_audit: bool,
    pub no_graph: bool,
    pub assume_yes: bool,
    pub dry_run: bool,
    pub verbose: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(".froot"),
            no_audit: false,
            no_graph: false,
            assume_yes: false,
            dry_run: false,
            verbose: false,
        }
    }
}

/// Result of one engine invocation, rendered by the CLI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub module_id: String,
    pub target: String,
    pub impact: Impact,
    pub dry_run: bool,
    pub result: ModuleResult,
}

/// Orchestrates module execution, confirmation gating, graph writes, and audit.
pub struct Engine {
    config: EngineConfig,
    registry: ModuleRegistry,
    audit: AuditBus,
    graph: Option<Mutex<GraphStore>>,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Result<Self, CoreError> {
        let state_dir = &config.state_dir;
        if (!config.no_audit || !config.no_graph) && !state_dir.as_os_str().is_empty() {
            fs::create_dir_all(state_dir)?;
        }
        let audit = if config.no_audit {
            AuditBus::new(None)
        } else {
            AuditBus::new(Some(default_audit_path(state_dir)))
        };
        let graph = if config.no_graph {
            None
        } else {
            Some(Mutex::new(GraphStore::open(&default_graph_path(
                state_dir,
            ))?))
        };
        Ok(Self {
            config,
            registry: ModuleRegistry::new(),
            audit,
            graph,
        })
    }

    pub fn register(&mut self, module: Box<dyn Module>) {
        self.registry.register(module);
    }

    pub fn registry(&self) -> &ModuleRegistry {
        &self.registry
    }

    pub async fn run(&self, module_id: &str, target: &str) -> Result<RunReport, CoreError> {
        let module = self
            .registry
            .get(module_id)
            .ok_or_else(|| CoreError::ModuleNotFound(module_id.to_string()))?;
        let meta = module.meta();
        let dry_run = self.config.dry_run;

        if meta.impact.requires_confirmation() && !dry_run && !self.config.assume_yes {
            let record = AuditRecord {
                timestamp_ms: now_ms(),
                module_id: meta.id.clone(),
                target: target.to_string(),
                impact: meta.impact,
                dry_run: false,
                status: "refused".to_string(),
                summary: "confirmation required".to_string(),
                findings: 0,
            };
            self.audit.write(&record)?;
            return Err(CoreError::ConfirmationRequired {
                module: meta.id,
                impact: meta.impact.to_string(),
            });
        }

        let ctx = ModuleContext {
            target: target.to_string(),
            dry_run,
            state_dir: self.config.state_dir.clone(),
            verbose: self.config.verbose,
        };

        let outcome = if dry_run {
            module.dry_run(&ctx).await
        } else {
            module.run(&ctx).await
        };

        match outcome {
            Ok(result) => {
                if !dry_run {
                    self.persist_graph(&result)?;
                }
                let record = AuditRecord {
                    timestamp_ms: now_ms(),
                    module_id: meta.id.clone(),
                    target: target.to_string(),
                    impact: meta.impact,
                    dry_run,
                    status: "ok".to_string(),
                    summary: result.summary.clone(),
                    findings: result.findings.len(),
                };
                self.audit.write(&record)?;
                Ok(RunReport {
                    module_id: meta.id,
                    target: target.to_string(),
                    impact: meta.impact,
                    dry_run,
                    result,
                })
            }
            Err(err) => {
                let record = AuditRecord {
                    timestamp_ms: now_ms(),
                    module_id: meta.id,
                    target: target.to_string(),
                    impact: meta.impact,
                    dry_run,
                    status: "error".to_string(),
                    summary: err.to_string(),
                    findings: 0,
                };
                let _ = self.audit.write(&record);
                Err(err)
            }
        }
    }

    fn persist_graph(&self, result: &ModuleResult) -> Result<(), CoreError> {
        let Some(graph) = &self.graph else {
            return Ok(());
        };
        let graph = graph
            .lock()
            .map_err(|_| CoreError::State("graph lock poisoned".to_string()))?;
        for node in &result.nodes {
            graph.upsert_node(node)?;
        }
        for edge in &result.edges {
            graph.upsert_edge(edge)?;
        }
        Ok(())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
