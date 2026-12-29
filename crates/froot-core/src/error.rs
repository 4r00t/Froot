use thiserror::Error;

/// Typed errors returned by the shared Froot core.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("state error: {0}")]
    State(String),

    #[error("module not found: {0}")]
    ModuleNotFound(String),

    #[error("confirmation required for {module} (impact {impact}); pass --yes or --dry-run")]
    ConfirmationRequired { module: String, impact: String },

    #[error("module execution failed: {0}")]
    Execution(String),
}
