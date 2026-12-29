use froot_core::{Finding, Severity};
use serde::{Deserialize, Serialize};

use crate::client::{validate_http_url, WebClient};
use crate::error::WebError;
use crate::words;

const PROBE_VALUE: &str = "frootprobe";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamsConfig {
    pub words: Vec<String>,
    pub method: String,
}

impl Default for ParamsConfig {
    fn default() -> Self {
        Self {
            words: words::default_params(),
            method: "GET".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamResult {
    pub name: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub reflected: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamsReport {
    pub url: String,
    pub baseline_status: u16,
    pub baseline_length: usize,
    pub dynamic: bool,
    pub results: Vec<ParamResult>,
    pub findings: Vec<Finding>,
}

pub async fn discover_params(
    client: &WebClient,
    target: &str,
    config: &ParamsConfig,
) -> Result<ParamsReport, WebError> {
    let parsed = validate_http_url(target)?;
    let method = if config.method.trim().is_empty() {
        "GET".to_string()
    } else {
        config.method.to_ascii_uppercase()
    };

    let first_baseline = client.send(&method, parsed.as_str(), None).await?;
    let baseline = client.send(&method, parsed.as_str(), None).await?;
    let dynamic = first_baseline.body != baseline.body;
    let baseline_length = baseline.body.len();
    let baseline_status = baseline.status;
    let baseline_location = baseline.location();
    let baseline_cookies = baseline.header_all("set-cookie").len();

    let mut results = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for word in &config.words {
        let word = word.trim();
        if word.is_empty() || !seen.insert(word.to_string()) {
            continue;
        }
        let mut probe = parsed.clone();
        probe.set_fragment(None);
        {
            let mut pairs = probe.query_pairs_mut();
            pairs.append_pair(word, PROBE_VALUE);
        }
        let probe_url = probe.to_string();
        if !client.is_allowed(&probe_url) {
            continue;
        }
        let Ok(response) = client.send(&method, &probe_url, None).await else {
            continue;
        };

        let mut reasons = Vec::new();
        if response.status != baseline_status {
            reasons.push(format!(
                "status changed ({} -> {})",
                baseline_status, response.status
            ));
        }
        let tolerance = if dynamic {
            first_baseline.body.len().abs_diff(baseline_length) + 20
        } else {
            0
        };
        let delta = response.body.len().abs_diff(baseline_length);
        if delta > tolerance {
            reasons.push(format!(
                "response length changed ({} -> {})",
                baseline_length,
                response.body.len()
            ));
        }
        let reflected = response.body.contains(PROBE_VALUE);
        if reflected {
            reasons.push("parameter value reflected in response".to_string());
        }
        let location = response.location();
        if location != baseline_location && location.is_some() {
            reasons.push(format!(
                "redirect location changed ({} -> {})",
                baseline_location.as_deref().unwrap_or("none"),
                location.as_deref().unwrap_or("none")
            ));
        }
        if response.header_all("set-cookie").len() != baseline_cookies {
            reasons.push("Set-Cookie count changed".to_string());
        }

        if !reasons.is_empty() {
            results.push(ParamResult {
                name: word.to_string(),
                url: probe_url,
                status: response.status,
                length: response.body.len(),
                reflected,
                reasons,
            });
        }
    }
    results.sort_by(|a, b| a.name.cmp(&b.name));

    let findings = results
        .iter()
        .map(|result| Finding {
            title: format!("Hidden parameter detected: {}", result.name),
            severity: Severity::Info,
            description: format!(
                "Parameter '{}' changed the response: {}.",
                result.name,
                result.reasons.join("; ")
            ),
            evidence: Some(result.url.clone()),
        })
        .collect();

    Ok(ParamsReport {
        url: parsed.to_string(),
        baseline_status,
        baseline_length,
        dynamic,
        results,
        findings,
    })
}

/// Utility kept public so callers can build probe URLs consistently.
pub fn append_param(target: &str, name: &str, value: &str) -> Result<String, WebError> {
    let mut url = validate_http_url(target)?;
    url.query_pairs_mut().append_pair(name, value);
    Ok(url.to_string())
}
