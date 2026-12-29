use froot_core::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("failed to parse nmap XML: {0}")]
    Parse(String),

    #[error("nmap argument '{0}' is not allowed; Froot controls nmap XML output (-oX -)")]
    InvalidArgs(String),

    #[error("nmap not found ({0}); install nmap or pass --nmap-path")]
    NmapNotFound(String),

    #[error("failed to run nmap: {0}")]
    Io(String),

    #[error("nmap timed out after {0}s")]
    Timeout(u64),

    #[error("nmap exited with status {status}: {stderr}")]
    NmapFailed { status: String, stderr: String },
}

impl From<NetError> for CoreError {
    fn from(value: NetError) -> Self {
        CoreError::Execution(value.to_string())
    }
}
