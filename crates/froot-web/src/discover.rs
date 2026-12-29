use std::collections::HashSet;
use std::sync::Arc;

use froot_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::client::{validate_http_url, HttpResponse, WebClient};
use crate::error::WebError;
use crate::words;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverConfig {
    pub words: Vec<String>,
    pub method: String,
}

impl Default for DiscoverConfig {
    fn default() -> Self {
        Self {
            words: words::default_paths(),
            method: "GET".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverResult {
    pub path: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub title: Option<String>,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoverReport {
    pub base_url: String,
    pub baseline_status: Option<u16>,
    pub baseline_length: usize,
    pub results: Vec<DiscoverResult>,
    pub findings: Vec<Finding>,
}

pub async fn discover(
    client: &WebClient,
    base_url: &str,
    config: &DiscoverConfig,
) -> Result<DiscoverReport, WebError> {
    let mut base = validate_http_url(base_url)?;
    let mut path = base.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
        base.set_path(&path);
    }
    base.set_query(None);
    base.set_fragment(None);
    let base_string = base.to_string();
    let method = if config.method.trim().is_empty() {
        "GET".to_string()
    } else {
        config.method.to_ascii_uppercase()
    };

    let baseline_url = format!(
        "{}froot-nonexistent-probe-{}",
        base_string,
        std::process::id()
    );
    let baseline = client.send(&method, &baseline_url, None).await?;
    let baseline_title = baseline.title();

    let mut words_seen = HashSet::new();
    let mut candidates = Vec::new();
    for word in &config.words {
        let word = word.trim().trim_start_matches('/');
        if word.is_empty() || word.contains("://") || !words_seen.insert(word.to_string()) {
            continue;
        }
        let url = format!("{base_string}{word}");
        if !client.is_allowed(&url) {
            continue;
        }
        candidates.push((format!("/{word}"), url));
    }

    let semaphore = Arc::new(Semaphore::new(client.config().threads.max(1)));
    let mut set = JoinSet::new();
    for (path, url) in candidates {
        let client = client.clone();
        let method = method.clone();
        let semaphore = Arc::clone(&semaphore);
        set.spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            let outcome = client.send(&method, &url, None).await;
            (path, url, outcome)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = set.join_next().await {
        let Ok((path, url, outcome)) = joined else {
            continue;
        };
        let Ok(response) = outcome else {
            continue;
        };
        if looks_like_baseline(&response, &baseline, baseline_title.as_deref(), &method) {
            continue;
        }
        results.push(DiscoverResult {
            path,
            url,
            status: response.status,
            length: response.body.len(),
            title: response.title(),
            redirect: response.location(),
        });
    }
    results.sort_by(|a, b| a.path.cmp(&b.path));

    let mut findings = Vec::new();
    for result in &results {
        if is_sensitive_path(&result.path) && matches!(result.status, 200 | 204 | 301 | 302 | 403) {
            let severity = match result.status {
                403 => Severity::Low,
                _ => Severity::Medium,
            };
            findings.push(Finding {
                title: format!("Sensitive path exposed: {}", result.path),
                severity,
                description: format!(
                    "{} returned HTTP {} ({} bytes).",
                    result.path, result.status, result.length
                ),
                evidence: Some(result.url.clone()),
            });
        }
    }

    Ok(DiscoverReport {
        base_url: base_string,
        baseline_status: Some(baseline.status),
        baseline_length: baseline.body.len(),
        results,
        findings,
    })
}

fn looks_like_baseline(
    response: &HttpResponse,
    baseline: &HttpResponse,
    baseline_title: Option<&str>,
    method: &str,
) -> bool {
    if response.status != baseline.status {
        return false;
    }
    if response.body == baseline.body {
        return true;
    }
    if baseline.status == 404 || baseline.status == 410 {
        return true;
    }
    if method.eq_ignore_ascii_case("HEAD") {
        // HEAD responses have no body to compare; rely on status only.
        return true;
    }
    // A catch-all 200 page that varies slightly (timestamps, request IDs, etc.).
    let title_same = response.title().as_deref() == baseline_title;
    let length_close = response.body.len().abs_diff(baseline.body.len()) <= 16;
    title_same && length_close
}

fn is_sensitive_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".git",
        ".env",
        "config",
        "backup",
        "phpinfo",
        "server-status",
        "actuator",
        "wp-config",
        "swagger",
        "openapi",
        "console",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}
