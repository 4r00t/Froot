use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::client::HttpResponse;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technology {
    pub name: String,
    pub category: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintReport {
    pub url: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub generator: Option<String>,
    pub technologies: Vec<Technology>,
    pub cookies: Vec<String>,
}

pub fn fingerprint(resp: &HttpResponse) -> FingerprintReport {
    let server = resp.header("server").map(ToString::to_string);
    let powered_by = resp.header("x-powered-by").map(ToString::to_string);
    let generator = extract_generator(&resp.body);
    let cookies = resp
        .header_all("set-cookie")
        .iter()
        .filter_map(|raw| raw.split(';').next())
        .filter_map(|pair| {
            pair.split_once('=')
                .map(|(name, _)| name.trim().to_string())
        })
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();

    let mut technologies: Vec<Technology> = Vec::new();
    let mut add = |name: &str, category: &str, evidence: String| {
        if !technologies.iter().any(|tech| tech.name == name) {
            technologies.push(Technology {
                name: name.to_string(),
                category: category.to_string(),
                evidence,
            });
        }
    };

    if let Some(server) = &server {
        let lower = server.to_ascii_lowercase();
        if lower.contains("nginx") {
            add("Nginx", "web-server", format!("Server: {server}"));
        }
        if lower.contains("apache") {
            add("Apache", "web-server", format!("Server: {server}"));
        }
        if lower.contains("microsoft-iis") || lower.contains("iis") {
            add("IIS", "web-server", format!("Server: {server}"));
        }
        if lower.contains("cloudflare") {
            add("Cloudflare", "cdn", format!("Server: {server}"));
        }
        if lower.contains("litespeed") {
            add("LiteSpeed", "web-server", format!("Server: {server}"));
        }
        if lower.contains("caddy") {
            add("Caddy", "web-server", format!("Server: {server}"));
        }
    }
    if let Some(powered) = &powered_by {
        let lower = powered.to_ascii_lowercase();
        if lower.contains("php") {
            add("PHP", "language", format!("X-Powered-By: {powered}"));
        }
        if lower.contains("asp.net") {
            add("ASP.NET", "framework", format!("X-Powered-By: {powered}"));
        }
        if lower.contains("express") {
            add("Express", "framework", format!("X-Powered-By: {powered}"));
        }
        if lower.contains("next.js") {
            add("Next.js", "framework", format!("X-Powered-By: {powered}"));
        }
    }
    if let Some(generator) = &generator {
        let lower = generator.to_ascii_lowercase();
        if lower.contains("wordpress") {
            add("WordPress", "cms", format!("meta generator: {generator}"));
        } else if lower.contains("drupal") {
            add("Drupal", "cms", format!("meta generator: {generator}"));
        } else if lower.contains("joomla") {
            add("Joomla", "cms", format!("meta generator: {generator}"));
        } else {
            add("Generator", "meta", format!("meta generator: {generator}"));
        }
    }

    let body = resp.body.as_str();
    let lower_body = body.to_ascii_lowercase();
    if lower_body.contains("wp-content") || lower_body.contains("wp-includes") {
        add(
            "WordPress",
            "cms",
            "/wp-content/ or /wp-includes/".to_string(),
        );
    }
    if lower_body.contains("drupal.settings") || lower_body.contains("sites/default/files") {
        add("Drupal", "cms", "Drupal assets".to_string());
    }
    if lower_body.contains("/media/jui/") || lower_body.contains("/components/com_") {
        add("Joomla", "cms", "Joomla assets".to_string());
    }
    if lower_body.contains("__next_data__") {
        add("Next.js", "framework", "__NEXT_DATA__".to_string());
    }
    if lower_body.contains("data-reactroot") || lower_body.contains("react-dom") {
        add("React", "javascript", "React markup".to_string());
    }
    if lower_body.contains("ng-version") || lower_body.contains("ng-app") {
        add("Angular", "javascript", "Angular markup".to_string());
    }
    if lower_body.contains("__vue__")
        || lower_body.contains("vue.js")
        || lower_body.contains("vue.min.js")
    {
        add("Vue.js", "javascript", "Vue markup".to_string());
    }
    if lower_body.contains("laravel") {
        add("Laravel", "framework", "Laravel reference".to_string());
    }
    if regex_is_match(r"(?i)jquery(?:\.min)?\.js", body) {
        add("jQuery", "javascript", "jQuery script".to_string());
    }
    if regex_is_match(r"(?i)bootstrap(?:\.min)?\.(?:css|js)", body) {
        add("Bootstrap", "css-framework", "Bootstrap asset".to_string());
    }
    if lower_body.contains("swagger-ui") || lower_body.contains("openapi") {
        add(
            "OpenAPI/Swagger",
            "api-docs",
            "OpenAPI reference".to_string(),
        );
    }

    if cookies
        .iter()
        .any(|name| name.eq_ignore_ascii_case("phpsessid"))
    {
        add("PHP", "language", "PHPSESSID cookie".to_string());
    }
    if cookies
        .iter()
        .any(|name| name.eq_ignore_ascii_case("jsessionid"))
    {
        add("Java", "language", "JSESSIONID cookie".to_string());
    }
    if cookies
        .iter()
        .any(|name| name.eq_ignore_ascii_case("asp.net_sessionid"))
    {
        add(
            "ASP.NET",
            "framework",
            "ASP.NET_SessionId cookie".to_string(),
        );
    }
    if cookies
        .iter()
        .any(|name| name.eq_ignore_ascii_case("csrftoken"))
    {
        add("Django", "framework", "csrftoken cookie".to_string());
    }
    if cookies
        .iter()
        .any(|name| name.starts_with("wordpress_") || name == "wp-settings")
    {
        add("WordPress", "cms", "WordPress cookie".to_string());
    }
    if cookies
        .iter()
        .any(|name| name.eq_ignore_ascii_case("laravel_session"))
    {
        add("Laravel", "framework", "laravel_session cookie".to_string());
    }

    FingerprintReport {
        url: resp.url.clone(),
        status: resp.status,
        title: resp.title(),
        server,
        powered_by,
        generator,
        technologies,
        cookies,
    }
}

fn extract_generator(body: &str) -> Option<String> {
    let re = Regex::new(
        r#"(?is)<meta[^>]+name\s*=\s*["']generator["'][^>]+content\s*=\s*["']([^"']+)["']"#,
    )
    .ok()?;
    if let Some(captures) = re.captures(body) {
        return captures.get(1).map(|m| m.as_str().trim().to_string());
    }
    let reversed = Regex::new(
        r#"(?is)<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]+name\s*=\s*["']generator["']"#,
    )
    .ok()?;
    reversed
        .captures(body)
        .and_then(|captures| captures.get(1).map(|m| m.as_str().trim().to_string()))
}

fn regex_is_match(pattern: &str, text: &str) -> bool {
    Regex::new(pattern)
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}
