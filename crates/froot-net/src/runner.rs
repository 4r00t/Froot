use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::error::NetError;
use crate::model::ScanResult;
use crate::parser::parse_nmap_xml;

#[derive(Debug, Clone)]
pub struct NmapOptions {
    pub target: String,
    /// Raw nmap options passed through verbatim (for example `["-sV", "-sC", "-Pn"]`).
    pub extra_args: Vec<String>,
    pub timeout_secs: u64,
    pub nmap_path: Option<PathBuf>,
}

impl Default for NmapOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            extra_args: Vec::new(),
            timeout_secs: 300,
            nmap_path: None,
        }
    }
}

/// Reject nmap arguments that would conflict with Froot's own XML output handling.
pub fn validate_args(args: &[String]) -> Result<(), NetError> {
    for arg in args {
        if arg == "--" || arg.starts_with("-o") {
            return Err(NetError::InvalidArgs(arg.clone()));
        }
    }
    Ok(())
}

pub fn build_args(options: &NmapOptions) -> Vec<String> {
    let mut args = vec!["-oX".to_string(), "-".to_string()];
    args.extend(options.extra_args.iter().cloned());
    args.push("--".to_string());
    args.push(options.target.clone());
    args
}

fn nmap_program(options: &NmapOptions) -> &Path {
    options
        .nmap_path
        .as_deref()
        .unwrap_or_else(|| Path::new("nmap"))
}

pub fn command_preview(options: &NmapOptions) -> String {
    format!(
        "{} {}",
        nmap_program(options).display(),
        build_args(options).join(" ")
    )
}

pub async fn run_nmap(options: &NmapOptions) -> Result<ScanResult, NetError> {
    validate_args(&options.extra_args)?;
    let program = nmap_program(options);
    let child = Command::new(program)
        .args(build_args(options))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                NetError::NmapNotFound(program.display().to_string())
            } else {
                NetError::Io(format!("failed to start {}: {err}", program.display()))
            }
        })?;

    let timeout_secs = options.timeout_secs.max(1);
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| NetError::Timeout(timeout_secs))?
        .map_err(|err| NetError::Io(err.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(NetError::NmapFailed {
            status: output.status.to_string(),
            stderr: if stderr.is_empty() {
                "(no stderr)".to_string()
            } else {
                stderr
            },
        });
    }

    let xml = String::from_utf8_lossy(&output.stdout);
    parse_nmap_xml(&xml)
}
