//! Shared core for the native Rust Froot workspace: data model, audit log,
//! SQLite attack graph, credentials, module contract, engine, and output.

pub mod audit;
pub mod credentials;
pub mod engine;
pub mod error;
pub mod graph;
pub mod model;
pub mod module;
pub mod output;
pub mod registry;

pub use audit::{default_audit_path, AuditBus, AuditRecord};
pub use credentials::{CredKind, Credential, CredentialStore};
pub use engine::{Engine, EngineConfig, RunReport};
pub use error::CoreError;
pub use graph::{default_graph_path, GraphStore};
pub use model::{Edge, Impact, Node, Phase};
pub use module::{
    Finding, Module, ModuleContext, ModuleMeta, ModuleResult, OptionSpec, ReportLine,
    ReportSection, Severity,
};
pub use output::{render_report, OutputFormat};
pub use registry::ModuleRegistry;
