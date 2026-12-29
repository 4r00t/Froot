use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::model::{Port, ScanResult};

const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTarget {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub tls: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebProbe {
    pub url: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Find open HTTP/HTTPS services in an nmap scan result.
pub fn discover_web_targets(scan: &ScanResult) -> Vec<WebTarget> {
    let mut targets = Vec::new();
    for host in &scan.hosts {
        for port in &host.ports {
            if !port.is_open() {
                continue;
            }
            let Some(tls) = web_tls(port) else {
                continue;
            };
            let scheme = if tls { "https" } else { "http" };
            let host_part = if host.address.contains(':') {
                format!("[{}]", host.address)
            } else {
                host.address.clone()
            };
            let default_port = if tls { 443 } else { 80 };
            let authority = if port.port == default_port {
                host_part
            } else {
                format!("{host_part}:{}", port.port)
            };
            targets.push(WebTarget {
                url: format!("{scheme}://{authority}/"),
                host: host.address.clone(),
                port: port.port,
                protocol: port.protocol.clone(),
                tls,
            });
        }
    }
    targets
}

fn web_tls(port: &Port) -> Option<bool> {
    let name = port
        .service
        .as_ref()
        .and_then(|service| service.name.as_deref())
        .unwrap_or("")
        .to_ascii_lowercase();
    match name.as_str() {
        "https" | "https-alt" | "ssl/https" | "ssl/http" => return Some(true),
        "http" | "http-proxy" | "http-alt" => return Some(false),
        "" | "unknown" => {}
        _ => return None,
    }
    match port.port {
        443 | 8443 => Some(true),
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => Some(false),
        _ => None,
    }
}

pub async fn probe_web_target(target: &WebTarget, timeout_secs: u64) -> Result<WebProbe, NetError> {
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 15));
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(Policy::none())
        .user_agent(concat!("froot/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| NetError::Io(format!("failed to build HTTP client: {err}")))?;

    let mut response = client
        .get(&target.url)
        .send()
        .await
        .map_err(|err| NetError::Io(format!("request to {} failed: {err}", target.url)))?;

    let status = response.status().as_u16();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string)
    };
    let server = header("server");
    let content_type = header("content-type");
    let location = header("location");

    let mut body = Vec::new();
    while body.len() < MAX_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_BODY_BYTES - body.len();
                let take = remaining.min(chunk.len());
                body.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&body);
    let title = extract_title(&text).map(|value| value.chars().take(200).collect());

    Ok(WebProbe {
        url: target.url.clone(),
        status: Some(status),
        server,
        content_type,
        title,
        location,
        error: None,
    })
}

fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let open_end = lower[start_tag..].find('>')? + start_tag;
    let close_start = lower[open_end + 1..].find("</title>")? + open_end + 1;
    let title = html.get(open_end + 1..close_start)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(title.split_whitespace().collect::<Vec<_>>().join(" "))
    }
}
