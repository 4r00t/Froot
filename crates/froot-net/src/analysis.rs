use froot_core::{Finding, Severity};

use crate::model::{Host, Port, Script};

#[derive(Debug, Clone)]
pub struct Observation {
    pub finding: Finding,
    pub suggestion: Option<String>,
}

fn first_line(output: &str) -> String {
    let line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    truncate(line, 160)
}

pub(crate) fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn observation(
    title: String,
    severity: Severity,
    description: String,
    suggestion: String,
) -> Observation {
    Observation {
        finding: Finding {
            title,
            severity,
            description,
            evidence: None,
        },
        suggestion: Some(suggestion),
    }
}

/// Classify open-port service names that are risky on their own.
pub fn classify_service(host: &Host, port: &Port) -> Option<Observation> {
    let label = port
        .service
        .as_ref()
        .map(|service| service.label())
        .unwrap_or_default();
    let name = port
        .service
        .as_ref()
        .and_then(|service| service.name.as_deref())
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower_label = label.to_ascii_lowercase();
    let scope = format!("{}:{}/{}", host.address, port.port, port.protocol);

    if name.contains("bindshell")
        || lower_label.contains("root shell")
        || lower_label.contains("bind shell")
    {
        return Some(observation(
            format!("Exposed root shell on {scope}"),
            Severity::High,
            format!(
                "Host {} exposes a bind/root shell service on {} ({}).",
                host.address, scope, label
            ),
            format!("Restrict or investigate the exposed root shell on {scope}"),
        ));
    }

    if name == "telnet" || (name.is_empty() && port.port == 23) {
        return Some(observation(
            format!("Telnet service exposed on {scope}"),
            Severity::Low,
            format!(
                "Host {} offers Telnet on {} ({}); credentials and traffic are sent in cleartext.",
                host.address, scope, label
            ),
            format!("Disable Telnet on {scope} in favor of SSH"),
        ));
    }

    None
}

/// Classify common risky NSE script output generically from script id/output.
/// `location` is the host address for host scripts or `host:port/proto` for port scripts.
pub fn classify_script(location: &str, script: &Script) -> Option<Observation> {
    let id = script.id.to_ascii_lowercase();
    let output = script.output.to_ascii_lowercase();
    let summary = first_line(&script.output);

    let vulnerable_line = script.output.lines().find(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("vulnerable") && !lower.contains("not vulnerable")
    });
    if let Some(line) = vulnerable_line {
        let severity = if id.contains("ms17-010") || id.contains("eternalblue") {
            Severity::Critical
        } else {
            Severity::High
        };
        return Some(observation(
            format!("NSE {} reports VULNERABLE on {location}", script.id),
            severity,
            format!(
                "NSE script '{}' reported a vulnerability on {}: {}",
                script.id,
                location,
                line.trim()
            ),
            format!("Investigate NSE {} on {}", script.id, location),
        ));
    }

    let anonymous_ftp = script.output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("anonymous ftp login allowed")
            || (id == "ftp-anon" && lower.contains("allowed") && !lower.contains("not allowed"))
    });
    if anonymous_ftp {
        return Some(observation(
            format!("Anonymous FTP login allowed on {location}"),
            Severity::Medium,
            format!(
                "Anonymous FTP login is allowed on {}: {}",
                location, summary
            ),
            format!("Review FTP access on {location}; disable anonymous login if not intended"),
        ));
    }

    let sslv2_supported = script.output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("sslv2")
            && lower.contains("supported")
            && !lower.contains("not supported")
            && !lower.contains("unsupported")
    });
    if sslv2_supported {
        return Some(observation(
            format!("SSLv2 supported on {location}"),
            Severity::Medium,
            format!("SSLv2 is supported on {}: {}", location, summary),
            format!("Disable SSLv2 on {location}"),
        ));
    }

    let smb_script =
        (id.contains("smb") && id.contains("security-mode")) || output.contains("message_signing");
    if smb_script {
        let signing_line = script.output.lines().map(str::trim).find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("message_signing") || lower.contains("signing")
        });
        if let Some(signing_line) = signing_line {
            let lower = signing_line.to_ascii_lowercase();
            let risky = lower.contains("disabled")
                || lower.contains("not required")
                || lower.contains("not enforced");
            if risky {
                let title = if lower.contains("disabled") {
                    format!("SMB message signing disabled on {location}")
                } else {
                    format!("SMB message signing not required on {location}")
                };
                return Some(observation(
                    title,
                    Severity::Medium,
                    format!(
                        "SMB signing is not enforced on {}: {}",
                        location,
                        signing_line.trim()
                    ),
                    format!("Review SMB signing configuration on {location}"),
                ));
            }
        }
    }

    None
}
