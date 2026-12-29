use froot_core::{Finding, Severity};
use serde::{Deserialize, Serialize};

use crate::client::HttpResponse;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderCheck {
    pub name: String,
    pub present: bool,
    pub value: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieReport {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeaderReport {
    pub url: String,
    pub status: u16,
    pub checks: Vec<HeaderCheck>,
    pub cookies: Vec<CookieReport>,
    pub findings: Vec<Finding>,
    pub raw_headers: Vec<(String, String)>,
}

pub fn analyze_headers(resp: &HttpResponse, tls: bool) -> HeaderReport {
    let mut checks = Vec::new();
    let mut findings = Vec::new();
    let header = |name: &str| resp.header(name).map(ToString::to_string);

    let csp = header("content-security-policy");
    checks.push(HeaderCheck {
        name: "Content-Security-Policy".to_string(),
        present: csp.is_some(),
        value: csp.clone(),
        note: if csp.is_none() {
            Some("no CSP restricts script or framing sources".to_string())
        } else {
            None
        },
    });
    match &csp {
        None => findings.push(Finding {
            title: "Missing Content-Security-Policy".to_string(),
            severity: Severity::Medium,
            description: "The response does not define a Content-Security-Policy header."
                .to_string(),
            evidence: None,
        }),
        Some(value) => {
            let lower = value.to_ascii_lowercase();
            let mut weaknesses = Vec::new();
            if lower.contains("unsafe-inline") {
                weaknesses.push("unsafe-inline");
            }
            if lower.contains("unsafe-eval") {
                weaknesses.push("unsafe-eval");
            }
            if lower.split(';').any(|part| part.trim() == "*") {
                weaknesses.push("wildcard source");
            }
            if !weaknesses.is_empty() {
                findings.push(Finding {
                    title: "Weak Content-Security-Policy".to_string(),
                    severity: Severity::Low,
                    description: format!(
                        "CSP contains permissive directives: {}",
                        weaknesses.join(", ")
                    ),
                    evidence: Some(value.clone()),
                });
            }
        }
    }

    if tls {
        let hsts = header("strict-transport-security");
        let (present, note) = match &hsts {
            None => (false, Some("HSTS is not enabled".to_string())),
            Some(value) => {
                let max_age = value
                    .split(';')
                    .find_map(|part| part.trim().strip_prefix("max-age="))
                    .and_then(|value| value.trim().parse::<u64>().ok());
                let note = match max_age {
                    Some(age) if age >= 31_536_000 => None,
                    Some(age) => Some(format!("max-age {age} is below one year")),
                    None => Some("max-age is missing or invalid".to_string()),
                };
                (true, note)
            }
        };
        checks.push(HeaderCheck {
            name: "Strict-Transport-Security".to_string(),
            present,
            value: hsts.clone(),
            note: note.clone(),
        });
        if !present {
            findings.push(Finding {
                title: "Missing Strict-Transport-Security".to_string(),
                severity: Severity::Medium,
                description: "HTTPS responses should set HSTS to prevent downgrade attacks."
                    .to_string(),
                evidence: None,
            });
        } else if note.is_some() {
            findings.push(Finding {
                title: "Weak Strict-Transport-Security".to_string(),
                severity: Severity::Low,
                description: note.clone().unwrap_or_default(),
                evidence: hsts,
            });
        }
    }

    let xfo = header("x-frame-options");
    let csp_frames = csp
        .as_deref()
        .map(|value| value.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    checks.push(HeaderCheck {
        name: "X-Frame-Options".to_string(),
        present: xfo.is_some() || csp_frames,
        value: xfo.clone(),
        note: if xfo.is_none() && !csp_frames {
            Some("clickjacking protection is not declared".to_string())
        } else {
            None
        },
    });
    if xfo.is_none() && !csp_frames {
        findings.push(Finding {
            title: "Missing X-Frame-Options".to_string(),
            severity: Severity::Low,
            description: "Neither X-Frame-Options nor CSP frame-ancestors restricts framing."
                .to_string(),
            evidence: None,
        });
    }

    let nosniff = header("x-content-type-options");
    let nosniff_ok = nosniff
        .as_deref()
        .map(|value| value.to_ascii_lowercase().contains("nosniff"))
        .unwrap_or(false);
    checks.push(HeaderCheck {
        name: "X-Content-Type-Options".to_string(),
        present: nosniff_ok,
        value: nosniff.clone(),
        note: if nosniff_ok {
            None
        } else {
            Some("MIME sniffing is not disabled".to_string())
        },
    });
    if !nosniff_ok {
        findings.push(Finding {
            title: "Missing X-Content-Type-Options: nosniff".to_string(),
            severity: Severity::Low,
            description: "Browsers may MIME-sniff responses without nosniff.".to_string(),
            evidence: nosniff,
        });
    }

    let referrer = header("referrer-policy");
    checks.push(HeaderCheck {
        name: "Referrer-Policy".to_string(),
        present: referrer.is_some(),
        value: referrer.clone(),
        note: if referrer.is_none() {
            Some("referrer leakage policy is not set".to_string())
        } else {
            None
        },
    });
    if referrer.is_none() {
        findings.push(Finding {
            title: "Missing Referrer-Policy".to_string(),
            severity: Severity::Low,
            description: "The response does not restrict Referer header leakage.".to_string(),
            evidence: None,
        });
    }

    let permissions = header("permissions-policy");
    checks.push(HeaderCheck {
        name: "Permissions-Policy".to_string(),
        present: permissions.is_some(),
        value: permissions.clone(),
        note: if permissions.is_none() {
            Some("browser feature policy is not set".to_string())
        } else {
            None
        },
    });
    if permissions.is_none() {
        findings.push(Finding {
            title: "Missing Permissions-Policy".to_string(),
            severity: Severity::Info,
            description: "The response does not restrict sensitive browser features.".to_string(),
            evidence: None,
        });
    }

    for leak in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        if let Some(value) = header(leak) {
            let label = match leak {
                "server" => "Server",
                "x-powered-by" => "X-Powered-By",
                other => other,
            };
            findings.push(Finding {
                title: format!("Information disclosure: {label} header"),
                severity: Severity::Info,
                description: format!("The {label} header reveals server software details."),
                evidence: Some(value),
            });
        }
    }

    let acao = header("access-control-allow-origin");
    let acac = header("access-control-allow-credentials");
    if let Some(origin) = &acao {
        let with_credentials = acac
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if origin.trim() == "*" && with_credentials {
            findings.push(Finding {
                title: "CORS misconfiguration: wildcard origin with credentials".to_string(),
                severity: Severity::High,
                description:
                    "Access-Control-Allow-Origin: * is combined with Allow-Credentials: true."
                        .to_string(),
                evidence: Some(format!("ACAO: {origin}; ACAC: true")),
            });
        } else if origin.trim() == "*" {
            findings.push(Finding {
                title: "CORS allows any origin".to_string(),
                severity: Severity::Low,
                description: "Access-Control-Allow-Origin is set to *.".to_string(),
                evidence: Some(origin.clone()),
            });
        }
        checks.push(HeaderCheck {
            name: "Access-Control-Allow-Origin".to_string(),
            present: true,
            value: Some(origin.clone()),
            note: None,
        });
    }

    let cookies = parse_cookies(resp, tls, &mut findings);

    HeaderReport {
        url: resp.url.clone(),
        status: resp.status,
        checks,
        cookies,
        findings,
        raw_headers: resp.headers.clone(),
    }
}

fn parse_cookies(resp: &HttpResponse, tls: bool, findings: &mut Vec<Finding>) -> Vec<CookieReport> {
    let mut reports = Vec::new();
    for raw in resp.header_all("set-cookie") {
        let mut parts = raw.split(';').map(str::trim);
        let Some(first) = parts.next() else { continue };
        let Some((name, _value)) = first.split_once('=') else {
            continue;
        };
        let name = name.trim().to_string();
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = None;
        for attr in parts {
            let lower = attr.to_ascii_lowercase();
            if lower == "secure" {
                secure = true;
            } else if lower == "httponly" {
                http_only = true;
            } else if let Some(value) = lower.strip_prefix("samesite=") {
                same_site = Some(value.trim().to_string());
            }
        }
        let mut issues = Vec::new();
        if !http_only {
            issues.push("cookie is missing HttpOnly".to_string());
        }
        if !secure {
            issues.push("cookie is missing Secure".to_string());
        }
        match same_site.as_deref() {
            None => issues.push("cookie is missing SameSite".to_string()),
            Some("none") if !secure => issues.push("SameSite=None requires Secure".to_string()),
            _ => {}
        }
        if !issues.is_empty() {
            let severity = if (same_site.as_deref() == Some("none") || tls) && !secure {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(Finding {
                title: format!("Weak cookie attributes: {name}"),
                severity,
                description: format!(
                    "Cookie '{name}' has insecure attributes: {}.",
                    issues.join("; ")
                ),
                evidence: Some(raw.to_string()),
            });
        }
        reports.push(CookieReport {
            name,
            secure,
            http_only,
            same_site,
            issues,
        });
    }
    reports
}
