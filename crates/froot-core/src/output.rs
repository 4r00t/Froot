use std::fmt;
use std::str::FromStr;

use crate::engine::RunReport;
use crate::error::CoreError;
use crate::module::{ReportLine, ReportSection};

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

    render_text_sections(&mut out, &report.result.sections);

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
                let evidence = evidence.trim();
                if !evidence.is_empty() && !finding.description.contains(evidence) {
                    for (index, line) in evidence.lines().enumerate() {
                        if index == 0 {
                            out.push_str(&format!("    evidence: {line}\n"));
                        } else {
                            out.push_str(&format!("      {line}\n"));
                        }
                    }
                }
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

fn render_text_sections(out: &mut String, sections: &[ReportSection]) {
    for section in sections {
        if section.lines.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{}:\n", section.title));
        for line in &section.lines {
            render_text_line(out, line, 2);
        }
    }
}

fn render_text_line(out: &mut String, line: &ReportLine, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
    if let Some(severity) = line.severity {
        out.push_str(&format!("[{}] ", severity.to_string().to_uppercase()));
    }
    out.push_str(&line.text);
    out.push('\n');
    for child in &line.children {
        render_text_line(out, child, indent + 2);
    }
}

fn render_markdown(report: &RunReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", report.module_id));
    out.push_str(&format!("- **Target:** {}\n", report.target));
    out.push_str(&format!("- **Impact:** {}\n", report.impact));
    out.push_str(&format!("- **Dry run:** {}\n\n", report.dry_run));
    out.push_str(&format!("## Summary\n\n{}\n\n", report.result.summary));

    for section in &report.result.sections {
        if section.lines.is_empty() {
            continue;
        }
        out.push_str(&format!("## {}\n\n", section.title));
        for line in &section.lines {
            render_markdown_line(&mut out, line, 0);
        }
        out.push('\n');
    }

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
                let evidence = evidence.trim();
                if !evidence.is_empty() && !finding.description.contains(evidence) {
                    out.push_str(&format!("  - Evidence: `{evidence}`\n"));
                }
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

fn render_markdown_line(out: &mut String, line: &ReportLine, depth: usize) {
    let indent = "  ".repeat(depth);
    if let Some(severity) = line.severity {
        out.push_str(&format!(
            "{indent}- **{}** {}\n",
            severity.to_string().to_uppercase(),
            line.text
        ));
    } else {
        out.push_str(&format!("{indent}- {}\n", line.text));
    }
    for child in &line.children {
        render_markdown_line(out, child, depth + 1);
    }
}
