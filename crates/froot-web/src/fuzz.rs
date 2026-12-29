use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::client::{validate_http_url, WebClient, WebConfig};
use crate::error::WebError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzConfig {
    pub words: Vec<String>,
    pub method: String,
    pub body: Option<String>,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub filter_status: Vec<u16>,
    pub filter_size: Vec<usize>,
    pub threads: usize,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            words: Vec::new(),
            method: "GET".to_string(),
            body: None,
            content_type: None,
            headers: Vec::new(),
            filter_status: Vec::new(),
            filter_size: Vec::new(),
            threads: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzResult {
    pub word: String,
    pub url: String,
    pub status: Option<u16>,
    pub length: usize,
    pub title: Option<String>,
    pub location: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzReport {
    pub template: String,
    pub method: String,
    pub total: usize,
    pub results: Vec<FuzzResult>,
}

pub async fn fuzz(
    client: &WebClient,
    template: &str,
    config: &FuzzConfig,
) -> Result<FuzzReport, WebError> {
    if !template.contains("FUZZ") {
        return Err(WebError::Client(format!(
            "fuzz URL '{template}' must contain the FUZZ placeholder"
        )));
    }
    validate_http_url(&template.replace("FUZZ", "froot-probe"))?;
    let method = if config.method.trim().is_empty() {
        "GET".to_string()
    } else {
        config.method.to_ascii_uppercase()
    };

    let semaphore = Arc::new(Semaphore::new(config.threads.max(1)));
    let mut set = JoinSet::new();
    let mut total = 0usize;
    for word in &config.words {
        if word.trim().is_empty() {
            continue;
        }
        let url = template.replace("FUZZ", word);
        if !client.is_allowed(&url) {
            continue;
        }
        total += 1;
        let base_config = client.config().clone();
        let per_word_client = prepare_client(&base_config, word)?;
        let client_for_word = if per_word_client {
            WebClient::new(substitute_config(&base_config, word))?
        } else {
            client.clone()
        };
        let word = word.clone();
        let body = config
            .body
            .as_ref()
            .map(|value| value.replace("FUZZ", &word));
        let mut extra = config
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.replace("FUZZ", &word)))
            .collect::<Vec<_>>();
        if let Some(value) = &config.content_type {
            extra.push(("Content-Type".to_string(), value.clone()));
        }
        let method = method.clone();
        let semaphore = Arc::clone(&semaphore);
        let filters_status = config.filter_status.clone();
        let filters_size = config.filter_size.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            let outcome = client_for_word
                .send_with_headers(&method, &url, body.as_deref(), &extra)
                .await;
            let (result, filtered) = match outcome {
                Ok(response) => {
                    let length = response.body.len();
                    let filtered =
                        filters_status.contains(&response.status) || filters_size.contains(&length);
                    (
                        FuzzResult {
                            word,
                            url,
                            status: Some(response.status),
                            length,
                            title: response.title(),
                            location: response.location(),
                            error: None,
                        },
                        filtered,
                    )
                }
                Err(err) => (
                    FuzzResult {
                        word,
                        url,
                        status: None,
                        length: 0,
                        title: None,
                        location: None,
                        error: Some(err.to_string()),
                    },
                    false,
                ),
            };
            (result, filtered)
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok((result, filtered)) = joined {
            if !filtered {
                results.push(result);
            }
        }
    }
    results.sort_by(|a, b| a.word.cmp(&b.word));

    Ok(FuzzReport {
        template: template.to_string(),
        method,
        total,
        results,
    })
}

fn prepare_client(config: &WebConfig, word: &str) -> Result<bool, WebError> {
    let needs = config.headers.iter().any(|value| value.contains("FUZZ"))
        || config.cookies.iter().any(|value| value.contains("FUZZ"))
        || config
            .bearer_token
            .as_ref()
            .map(|value| value.contains("FUZZ"))
            .unwrap_or(false)
        || config
            .api_key
            .as_ref()
            .map(|value| value.contains("FUZZ"))
            .unwrap_or(false);
    if needs && word.is_empty() {
        return Err(WebError::Client("empty fuzz word".to_string()));
    }
    Ok(needs)
}

fn substitute_config(config: &WebConfig, word: &str) -> WebConfig {
    let mut config = config.clone();
    config.headers = config
        .headers
        .iter()
        .map(|value| value.replace("FUZZ", word))
        .collect();
    config.cookies = config
        .cookies
        .iter()
        .map(|value| value.replace("FUZZ", word))
        .collect();
    config.bearer_token = config.bearer_token.map(|value| value.replace("FUZZ", word));
    config.api_key = config.api_key.map(|value| value.replace("FUZZ", word));
    config
}
