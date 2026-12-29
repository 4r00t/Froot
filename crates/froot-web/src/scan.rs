use serde::{Deserialize, Serialize};

use crate::client::WebClient;
use crate::crawl::{crawl, CrawlConfig, CrawlReport};
use crate::discover::{discover, DiscoverConfig, DiscoverReport};
use crate::error::WebError;
use crate::fingerprint::{fingerprint, FingerprintReport};
use crate::headers::{analyze_headers, HeaderReport};
use crate::tls::{inspect_tls, TlsReport};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub crawl: CrawlConfig,
    pub discover_words: Vec<String>,
    pub discover_enabled: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            crawl: CrawlConfig::default(),
            discover_words: crate::words::default_paths(),
            discover_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub fingerprint: FingerprintReport,
    pub headers: HeaderReport,
    pub tls: Option<TlsReport>,
    pub crawl: CrawlReport,
    pub discover: Option<DiscoverReport>,
}

/// Safe recon sweep: fingerprint, headers, TLS (when https), bounded crawl, and content discovery.
pub async fn run_scan(
    client: &WebClient,
    target: &str,
    config: &ScanConfig,
) -> Result<ScanReport, WebError> {
    let root = client.get(target).await?;
    let fingerprint = fingerprint(&root);
    let headers = analyze_headers(&root, root.url.starts_with("https://"));
    let tls = if root.url.starts_with("https://") {
        inspect_tls(&root.url, client.config().timeout_secs)
            .await
            .ok()
    } else {
        None
    };
    let crawl_report = crawl(client, &root.url, &config.crawl).await?;
    let discover_report = if config.discover_enabled {
        Some(
            discover(
                client,
                &root.url,
                &DiscoverConfig {
                    words: config.discover_words.clone(),
                    method: "GET".to_string(),
                },
            )
            .await?,
        )
    } else {
        None
    };
    Ok(ScanReport {
        fingerprint,
        headers,
        tls,
        crawl: crawl_report,
        discover: discover_report,
    })
}
