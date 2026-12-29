use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::error::WebError;

pub const DEFAULT_PATHS: &[&str] = &[
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    ".git/HEAD",
    ".env",
    "admin",
    "admin/",
    "login",
    "login.php",
    "phpinfo.php",
    "server-status",
    "wp-login.php",
    "wp-admin/",
    "wp-json/",
    "api",
    "api/",
    "swagger.json",
    "openapi.json",
    "actuator",
    "config.php",
    "backup",
    "backup.zip",
    "index.html",
    "index.php",
    "test",
    "uploads/",
    "console",
    "dashboard",
    "graphql",
    "health",
];

pub const DEFAULT_PARAMS: &[&str] = &[
    "id", "page", "url", "redirect", "next", "return", "file", "path", "dir", "search", "q",
    "query", "lang", "view", "template", "cat", "category", "product", "user", "username", "name",
    "email", "debug", "test", "admin", "token", "key", "api_key", "callback", "format", "output",
    "preview", "download", "ref", "source", "action", "mode", "type", "sort", "filter", "limit",
    "offset", "fields", "include", "show", "item", "post", "p", "s",
];

pub fn default_paths() -> Vec<String> {
    DEFAULT_PATHS.iter().map(|word| word.to_string()).collect()
}

pub fn default_params() -> Vec<String> {
    DEFAULT_PARAMS.iter().map(|word| word.to_string()).collect()
}

pub fn load_wordlist(path: Option<&Path>, defaults: &[&str]) -> Result<Vec<String>, WebError> {
    let Some(path) = path else {
        return Ok(defaults.iter().map(|word| word.to_string()).collect());
    };
    let content = fs::read_to_string(path).map_err(|err| {
        WebError::Wordlist(format!("cannot read wordlist '{}': {err}", path.display()))
    })?;
    let mut seen = HashSet::new();
    let mut words = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if seen.insert(line.to_string()) {
            words.push(line.to_string());
        }
    }
    if words.is_empty() {
        return Err(WebError::Wordlist(format!(
            "wordlist '{}' contains no usable entries",
            path.display()
        )));
    }
    Ok(words)
}
