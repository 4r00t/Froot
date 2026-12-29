use std::collections::{HashSet, VecDeque};

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::client::WebClient;
use crate::error::WebError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlConfig {
    pub max_pages: usize,
    pub max_depth: usize,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            max_pages: 20,
            max_depth: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub inputs: Vec<String>,
    pub has_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlPage {
    pub url: String,
    pub depth: usize,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub content_type: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub outgoing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlReport {
    pub start_url: String,
    pub pages: Vec<CrawlPage>,
    pub links: Vec<String>,
    pub forms: Vec<FormInfo>,
    pub scripts: Vec<String>,
}

pub async fn crawl(
    client: &WebClient,
    start: &str,
    config: &CrawlConfig,
) -> Result<CrawlReport, WebError> {
    let parsed = crate::client::validate_http_url(start)?;
    let origin_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let max_pages = config.max_pages.max(1);
    let max_depth = config.max_depth;

    let mut queue = VecDeque::new();
    let mut queued = HashSet::new();
    let mut visited = HashSet::new();
    queue.push_back((parsed.to_string(), 0usize));
    queued.insert(parsed.to_string());

    let mut pages = Vec::new();
    let mut all_links = Vec::new();
    let mut link_seen = HashSet::new();
    let mut forms = Vec::new();
    let mut form_seen = HashSet::new();
    let mut scripts = Vec::new();
    let mut script_seen = HashSet::new();

    while let Some((url, depth)) = queue.pop_front() {
        if pages.len() >= max_pages {
            break;
        }
        if !visited.insert(url.clone()) {
            continue;
        }
        let response = match client.get(&url).await {
            Ok(response) => response,
            Err(err) => {
                pages.push(CrawlPage {
                    url,
                    depth,
                    status: None,
                    title: None,
                    content_type: None,
                    error: Some(err.to_string()),
                    outgoing: Vec::new(),
                });
                continue;
            }
        };

        let content_type = response.content_type().map(ToString::to_string);
        let is_html = content_type
            .as_deref()
            .map(|value| {
                let lower = value.to_ascii_lowercase();
                lower.contains("html") || lower.contains("xml") || lower.contains("text/plain")
            })
            .unwrap_or(true);
        let title = response.title();
        let mut outgoing = Vec::new();

        if is_html && !response.body.is_empty() {
            for raw in extract_links(&response.body) {
                let Some(absolute) = resolve_link(&response.url, &raw) else {
                    continue;
                };
                if link_seen.insert(absolute.clone()) {
                    all_links.push(absolute.clone());
                }
                let Ok(link_url) = Url::parse(&absolute) else {
                    continue;
                };
                if link_url.host_str().map(|h| h.to_ascii_lowercase()) != Some(origin_host.clone())
                {
                    continue;
                }
                if !client.is_allowed(&absolute) || !is_crawlable(&absolute) {
                    continue;
                }
                if outgoing.last() != Some(&absolute) {
                    outgoing.push(absolute.clone());
                }
                if depth < max_depth
                    && !visited.contains(&absolute)
                    && !queued.contains(&absolute)
                    && pages.len() + queue.len() < max_pages
                {
                    queued.insert(absolute.clone());
                    queue.push_back((absolute, depth + 1));
                }
            }
            for form in extract_forms(&response.body) {
                let key = format!("{}|{}|{}", form.action, form.method, form.inputs.join(","));
                if form_seen.insert(key) {
                    forms.push(form);
                }
            }
            for script in extract_scripts(&response.body, &response.url) {
                if script_seen.insert(script.clone()) {
                    scripts.push(script);
                }
            }
        }

        pages.push(CrawlPage {
            url,
            depth,
            status: Some(response.status),
            title,
            content_type,
            error: None,
            outgoing,
        });
    }

    Ok(CrawlReport {
        start_url: parsed.to_string(),
        pages,
        links: all_links,
        forms,
        scripts,
    })
}

fn is_crawlable(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let path = parsed.path().to_ascii_lowercase();
    ![
        ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
        ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip", ".tar", ".gz", ".mp3", ".mp4",
        ".webm", ".avi", ".mov",
    ]
    .iter()
    .any(|extension| path.ends_with(extension))
}

fn resolve_link(base: &str, raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.starts_with('#')
        || raw.starts_with("mailto:")
        || raw.starts_with("javascript:")
        || raw.starts_with("tel:")
        || raw.starts_with("data:")
    {
        return None;
    }
    let base = Url::parse(base).ok()?;
    let mut joined = base.join(raw).ok()?;
    joined.set_fragment(None);
    if !matches!(joined.scheme(), "http" | "https") {
        return None;
    }
    Some(joined.to_string())
}

pub fn extract_links(body: &str) -> Vec<String> {
    let pattern =
        Regex::new(r#"(?is)(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))"#)
            .expect("valid link regex");
    let mut links = Vec::new();
    for captures in pattern.captures_iter(body) {
        let value = captures
            .get(1)
            .or_else(|| captures.get(2))
            .or_else(|| captures.get(3))
            .map(|m| m.as_str().trim().to_string());
        if let Some(value) = value {
            if !value.is_empty() && value != "#" {
                links.push(value);
            }
        }
    }
    links
}

pub fn extract_forms(body: &str) -> Vec<FormInfo> {
    let form_re = Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).expect("form regex");
    let attr_re = Regex::new(r#"(?is)([a-zA-Z_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))"#)
        .expect("attr regex");
    let input_re = Regex::new(r#"(?is)<(?:input|select|textarea)\b([^>]*)>"#).expect("input regex");
    let mut forms = Vec::new();
    for captures in form_re.captures_iter(body) {
        let attrs = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let mut action = String::new();
        let mut method = "get".to_string();
        for attr in attr_re.captures_iter(attrs) {
            let name = attr
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let value = attr
                .get(2)
                .or_else(|| attr.get(3))
                .or_else(|| attr.get(4))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            if name == "action" {
                action = value;
            } else if name == "method" && !value.is_empty() {
                method = value;
            }
        }
        let mut inputs = Vec::new();
        let mut has_password = false;
        for input in input_re.captures_iter(inner) {
            let attrs = input.get(1).map(|m| m.as_str()).unwrap_or("");
            for attr in attr_re.captures_iter(attrs) {
                let name = attr
                    .get(1)
                    .map(|m| m.as_str().to_ascii_lowercase())
                    .unwrap_or_default();
                let value = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .or_else(|| attr.get(4))
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                if name == "name" && !value.is_empty() {
                    inputs.push(value);
                } else if name == "type" && value.eq_ignore_ascii_case("password") {
                    has_password = true;
                }
            }
        }
        forms.push(FormInfo {
            action,
            method,
            inputs,
            has_password,
        });
    }
    forms
}

fn extract_scripts(body: &str, base: &str) -> Vec<String> {
    let script_re =
        Regex::new(r#"(?is)<script\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))"#)
            .expect("script regex");
    let mut scripts = Vec::new();
    for captures in script_re.captures_iter(body) {
        let raw = captures
            .get(1)
            .or_else(|| captures.get(2))
            .or_else(|| captures.get(3))
            .map(|m| m.as_str().trim());
        if let Some(raw) = raw {
            if let Some(absolute) = resolve_link(base, raw) {
                scripts.push(absolute);
            }
        }
    }
    scripts
}
