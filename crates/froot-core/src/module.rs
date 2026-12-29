use std::fmt;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{Edge, Impact, Node, Phase};

/// Metadata describing one tunable option of a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionSpec {
    pub name: String,
    pub description: String,
    pub required: bool,
}

impl OptionSpec {
    pub fn new(name: impl Into<String>, description: impl Into<String>, required: bool) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            required,
        }
    }
}

/// Metadata every module exposes to the engine and help renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleMeta {
    pub id: String,
    pub summary: String,
    pub phase: Phase,
    pub impact: Impact,
    pub options: Vec<OptionSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub severity: Severity,
    pub description: String,
    #[serde(default)]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleResult {
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default)]
    pub suggestions: Vec<String>,
}

impl ModuleResult {
    pub fn summary(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            findings: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            data: serde_json::Value::Null,
            suggestions: Vec::new(),
        }
    }
}

/// Per-invocation context handed to a module by the engine.
#[derive(Debug, Clone)]
pub struct ModuleContext {
    pub target: String,
    pub dry_run: bool,
    pub state_dir: PathBuf,
    pub verbose: bool,
}

/// Technique contract implemented by every Froot module.
#[async_trait]
pub trait Module: Send + Sync {
    fn meta(&self) -> ModuleMeta;
    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError>;
    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError>;
}
