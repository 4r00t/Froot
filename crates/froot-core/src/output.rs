use std::fmt;
use std::str::FromStr;

use crate::engine::RunReport;
use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Markdown,
}

impl FromStr for OutputFormat {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "text" => Ok(OutputFormat::Text),
            "json" => Ok(OutputFormat::Json),
            "markdown" | "md" => Ok(OutputFormat::Markdown),
            other => Err(format!(
                "unknown format '{other}' (expected text, json, or markdown)"
            )),
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OutputFormat::Text => "text",
            OutputFormat::Json => "json",
            OutputFormat::Markdown => "markdown",
        })
    }
}

pub fn render_report(report: &RunReport, format: OutputFormat) -> Result<String, CoreError> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Text => Ok(render_text(report)),
        OutputFormat::Markdown => Ok(render_markdown(report)),
    }
}

fn render_text(report: &RunReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Module: {}\n", report.module_id));
    out.push_str(&format!("Target: {}\n", report.target));
    out.push_str(&format!("Impact: {}\n", report.impact));
    out.push_str(&format!("Dry run: {}\n", report.dry_run));
    out.push_str(&format!("\nSummary: {}\n", report.result.summary));

    if !report.result.findings.is_empty() {
        out.push_str(&format!("\nFindings ({}):\n", report.result.findings.len()));
        for finding in &report.result.findings {
            out.push_str(&format!(
                "  [{}] {} — {}\n",
                finding.severity.to_string().to_uppercase(),
                finding.title,
                finding.description
            ));
            if let Some(evidence) = &finding.evidence {
                out.push_str(&format!("    evidence: {evidence}\n"));
            }
        }
    }

    if !report.result.suggestions.is_empty() {
        out.push_str("\nSuggestions:\n");
        for suggestion in &report.result.suggestions {
            out.push_str(&format!("  - {suggestion}\n"));
        }
    }

    out.push_str(&format!(
        "\nGraph: {} node(s), {} edge(s)\n",
        report.result.nodes.len(),
        report.result.edges.len()
    ));
    out
}

fn render_markdown(report: &RunReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", report.module_id));
    out.push_str(&format!("- **Target:** {}\n", report.target));
    out.push_str(&format!("- **Impact:** {}\n", report.impact));
    out.push_str(&format!("- **Dry run:** {}\n\n", report.dry_run));
    out.push_str(&format!("## Summary\n\n{}\n\n", report.result.summary));

    out.push_str("## Findings\n\n");
    if report.result.findings.is_empty() {
        out.push_str("No findings.\n\n");
    } else {
        for finding in &report.result.findings {
            out.push_str(&format!(
                "- **{}** ({})\n  - {}\n",
                finding.title, finding.severity, finding.description
            ));
            if let Some(evidence) = &finding.evidence {
                out.push_str(&format!("  - Evidence: `{evidence}`\n"));
            }
        }
        out.push('\n');
    }

    out.push_str("## Suggestions\n\n");
    if report.result.suggestions.is_empty() {
        out.push_str("None.\n\n");
    } else {
        for suggestion in &report.result.suggestions {
            out.push_str(&format!("- {suggestion}\n"));
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "## Graph\n\n- Nodes: {}\n- Edges: {}\n",
        report.result.nodes.len(),
        report.result.edges.len()
    ));
    out
}
