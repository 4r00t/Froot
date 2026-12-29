//! Native Rust web reconnaissance and discovery modules.

pub mod client;
pub mod crawl;
pub mod discover;
pub mod error;
pub mod fingerprint;
pub mod fuzz;
pub mod headers;
pub mod module;
pub mod params;
pub mod scan;
pub mod tls;
pub mod words;

pub use client::{HttpResponse, WebClient, WebConfig};
pub use error::WebError;
pub use module::{
    WebCrawlModule, WebDiscoverModule, WebFingerprintModule, WebFuzzModule, WebHeadersModule,
    WebParamsModule, WebScanModule, WebTlsModule,
};
