use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::Impact;

/// One audit line per `(module, target)` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp_ms: u64,
    pub module_id: String,
    pub target: String,
    pub impact: Impact,
    pub dry_run: bool,
    pub status: String,
    pub summary: String,
    pub findings: usize,
}

/// Append-only JSONL audit log. `None` path disables auditing.
#[derive(Debug, Clone)]
pub struct AuditBus {
    path: Option<PathBuf>,
}

impl AuditBus {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn write(&self, record: &AuditRecord) -> Result<(), CoreError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let line = serde_json::to_string(record)?;
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

pub fn default_audit_path(state_dir: &Path) -> PathBuf {
    state_dir.join("audit.jsonl")
}
