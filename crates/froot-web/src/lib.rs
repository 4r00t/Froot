//! Native Rust web reconnaissance and discovery modules.

pub mod client;
pub mod crawl;
pub mod error;
pub mod fingerprint;
pub mod headers;
pub mod module;
pub mod tls;

pub use client::{HttpResponse, WebClient, WebConfig};
pub use error::WebError;
pub use module::{WebCrawlModule, WebFingerprintModule, WebHeadersModule, WebTlsModule};
