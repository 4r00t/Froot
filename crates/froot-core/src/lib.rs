//! Shared core for the native Rust Froot workspace: data model, audit log,
//! SQLite attack graph, credentials, module contract, engine, and output.

pub mod audit;
pub mod credentials;
pub mod error;
pub mod graph;
pub mod model;

pub use audit::{default_audit_path, AuditBus, AuditRecord};
pub use credentials::{CredKind, Credential, CredentialStore};
pub use error::CoreError;
pub use graph::{default_graph_path, GraphStore};
pub use model::{Edge, Impact, Node, Phase};
