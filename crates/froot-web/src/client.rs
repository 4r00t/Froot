use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, COOKIE, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::WebError;

pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Transport and authentication settings shared by every web module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    pub bearer_token: Option<String>,
    pub api_key: Option<String>,
    pub api_key_header: String,
    pub user_agent: String,
    pub timeout_secs: u64,
    pub proxy: Option<String>,
    pub insecure: bool,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    /// Minimum delay between request starts, in milliseconds.
    pub rate_ms: u64,
    pub threads: usize,
    pub retries: u32,
    pub exclude_paths: Vec<String>,
    pub exclude_hosts: Vec<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            cookies: Vec::new(),
            bearer_token: None,
            api_key: None,
            api_key_header: "X-API-Key".to_string(),
            user_agent: concat!("froot/", env!("CARGO_PKG_VERSION")).to_string(),
            timeout_secs: 15,
            proxy: None,
            insecure: false,
            follow_redirects: true,
            max_redirects: 5,
            rate_ms: 0,
            threads: 5,
            retries: 1,
            exclude_paths: Vec::new(),
            exclude_hosts: Vec::new(),
        }
    }
}

/// Captured HTTP response body and metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub truncated: bool,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub fn location(&self) -> Option<String> {
        self.header("location").map(ToString::to_string)
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    pub fn title(&self) -> Option<String> {
        extract_title(&self.body)
    }
}

pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let open_end = lower[start_tag..].find('>')? + start_tag;
    let close_start = lower[open_end + 1..].find("</title>")? + open_end + 1;
    let title = html.get(open_end + 1..close_start)?.trim();
    if title.is_empty() {
        None
    } else {
        let collapsed = title.split_whitespace().collect::<Vec<_>>().join(" ");
        Some(collapsed.chars().take(200).collect())
    }
}

/// Reusable HTTP client with auth defaults, redirects, retries, and rate limiting.
#[derive(Debug, Clone)]
pub struct WebClient {
    client: reqwest::Client,
    config: WebConfig,
    last_request: std::sync::Arc<Mutex<Option<Instant>>>,
}

impl WebClient {
    pub fn new(config: WebConfig) -> Result<Self, WebError> {
        let headers = build_default_headers(&config)?;
        let timeout = Duration::from_secs(config.timeout_secs.clamp(1, 120));
        let redirect = if config.follow_redirects {
            Policy::limited(config.max_redirects.clamp(0, 20))
        } else {
            Policy::none()
        };
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(redirect)
            .default_headers(headers);
        if config.insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(proxy) = &config.proxy {
            let parsed = reqwest::Proxy::all(proxy)
                .map_err(|err| WebError::Client(format!("invalid proxy '{proxy}': {err}")))?;
            builder = builder.proxy(parsed);
        }
        let client = builder
            .build()
            .map_err(|err| WebError::Client(format!("failed to build HTTP client: {err}")))?;
        Ok(Self {
            client,
            config,
            last_request: std::sync::Arc::new(Mutex::new(None)),
        })
    }

    pub fn config(&self) -> &WebConfig {
        &self.config
    }

    pub async fn get(&self, url: &str) -> Result<HttpResponse, WebError> {
        self.send("GET", url, None).await
    }

    pub async fn send(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<HttpResponse, WebError> {
        self.send_with_headers(method, url, body, &[]).await
    }

    pub async fn send_with_headers(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        extra_headers: &[(String, String)],
    ) -> Result<HttpResponse, WebError> {
        let parsed = validate_http_url(url)?;
        let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|err| WebError::Client(format!("invalid HTTP method '{method}': {err}")))?;

        let attempts = self.config.retries.saturating_add(1);
        let mut last_error = None;
        for attempt in 0..attempts {
            self.throttle().await;
            let mut request = self.client.request(method.clone(), parsed.clone());
            if let Some(body) = body {
                request = request.body(body.to_string());
            }
            for (name, value) in extra_headers {
                let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                    WebError::Client(format!("invalid header name '{name}': {err}"))
                })?;
                let header_value = HeaderValue::from_str(value).map_err(|err| {
                    WebError::Client(format!("invalid header value for '{name}': {err}"))
                })?;
                request = request.header(header_name, header_value);
            }
            match request.send().await {
                Ok(mut response) => {
                    let status = response.status().as_u16();
                    let final_url = response.url().to_string();
                    let headers = response
                        .headers()
                        .iter()
                        .filter_map(|(name, value)| {
                            value
                                .to_str()
                                .ok()
                                .map(|value| (name.as_str().to_string(), value.to_string()))
                        })
                        .collect::<Vec<_>>();
                    let mut bytes = Vec::new();
                    let mut truncated = false;
                    loop {
                        if bytes.len() >= MAX_BODY_BYTES {
                            truncated = true;
                            break;
                        }
                        match response.chunk().await {
                            Ok(Some(chunk)) => {
                                let remaining = MAX_BODY_BYTES - bytes.len();
                                let take = remaining.min(chunk.len());
                                bytes.extend_from_slice(&chunk[..take]);
                                if take < chunk.len() {
                                    truncated = true;
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => break,
                        }
                    }
                    let body = String::from_utf8_lossy(&bytes).to_string();
                    return Ok(HttpResponse {
                        url: final_url,
                        status,
                        headers,
                        body,
                        truncated,
                    });
                }
                Err(err) => {
                    last_error = Some(err);
                    if attempt + 1 < attempts {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
        Err(WebError::Request(format!(
            "request to '{url}' failed: {}",
            last_error
                .map(|err| format_error_chain(&err))
                .unwrap_or_else(|| "unknown error".to_string())
        )))
    }

    /// Whether a discovered URL passes `--exclude-host` / `--exclude-path` rules.
    pub fn is_allowed(&self, url: &str) -> bool {
        let Ok(parsed) = Url::parse(url) else {
            return false;
        };
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        for excluded in &self.config.exclude_hosts {
            let excluded = excluded.to_ascii_lowercase();
            if host == excluded || host.ends_with(&format!(".{excluded}")) {
                return false;
            }
        }
        let path = parsed.path();
        for excluded in &self.config.exclude_paths {
            if !excluded.is_empty() && path.starts_with(excluded.as_str()) {
                return false;
            }
        }
        true
    }

    async fn throttle(&self) {
        if self.config.rate_ms == 0 {
            return;
        }
        let interval = Duration::from_millis(self.config.rate_ms);
        let mut last = self.last_request.lock().await;
        if let Some(previous) = *last {
            let elapsed = previous.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        *last = Some(Instant::now());
    }
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(source) = current {
        let text = source.to_string();
        if !parts.iter().any(|part| part == &text) {
            parts.push(text);
        }
        current = source.source();
    }
    parts.join(": ")
}

pub fn validate_http_url(url: &str) -> Result<Url, WebError> {
    let parsed = Url::parse(url).map_err(|err| WebError::InvalidUrl {
        url: url.to_string(),
        reason: err.to_string(),
    })?;
    match parsed.scheme() {
        "http" | "https" => Ok(parsed),
        other => Err(WebError::UnsupportedScheme(format!("{url} ({other})"))),
    }
}

fn build_default_headers(config: &WebConfig) -> Result<HeaderMap, WebError> {
    let mut headers = HeaderMap::new();
    if !config.cookies.is_empty() {
        let value = config.cookies.join("; ");
        let header = HeaderValue::from_str(&value)
            .map_err(|err| WebError::Client(format!("invalid cookie value: {err}")))?;
        headers.insert(COOKIE, header);
    }
    if let Some(token) = &config.bearer_token {
        let value = format!("Bearer {token}");
        let header = HeaderValue::from_str(&value)
            .map_err(|err| WebError::Client(format!("invalid bearer token: {err}")))?;
        headers.insert(AUTHORIZATION, header);
    }
    if let Some(key) = &config.api_key {
        let name = HeaderName::from_bytes(config.api_key_header.as_bytes())
            .map_err(|err| WebError::Client(format!("invalid API key header name: {err}")))?;
        let value = HeaderValue::from_str(key)
            .map_err(|err| WebError::Client(format!("invalid API key value: {err}")))?;
        headers.insert(name, value);
    }
    let mut has_user_agent = false;
    for line in &config.headers {
        let Some((name, value)) = line.split_once(':') else {
            return Err(WebError::Client(format!(
                "invalid --header '{line}' (expected 'Name: Value')"
            )));
        };
        let name = name.trim();
        let value = value.trim();
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|err| WebError::Client(format!("invalid header name '{name}': {err}")))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|err| WebError::Client(format!("invalid header value for '{name}': {err}")))?;
        if header_name == USER_AGENT {
            has_user_agent = true;
        }
        headers.insert(header_name, header_value);
    }
    if !has_user_agent {
        let value = HeaderValue::from_str(&config.user_agent)
            .map_err(|err| WebError::Client(format!("invalid user agent: {err}")))?;
        headers.insert(USER_AGENT, value);
    }
    Ok(headers)
}
