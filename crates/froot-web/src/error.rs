use froot_core::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WebError {
    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("unsupported URL scheme in '{0}' (expected http or https)")]
    UnsupportedScheme(String),

    #[error("HTTP request failed: {0}")]
    Request(String),

    #[error("client error: {0}")]
    Client(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("wordlist error: {0}")]
    Wordlist(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<WebError> for CoreError {
    fn from(value: WebError) -> Self {
        CoreError::Execution(value.to_string())
    }
}
