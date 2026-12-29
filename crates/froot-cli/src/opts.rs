use std::path::PathBuf;

use clap::Args;
use froot_core::{EngineConfig, OutputFormat};

fn parse_format(value: &str) -> Result<OutputFormat, String> {
    value.parse()
}

/// Options shared by every Froot command.
#[derive(Debug, Clone, Args)]
pub struct GlobalOpts {
    /// Output format: text, json, or markdown
    #[arg(
        long,
        global = true,
        value_name = "FORMAT",
        default_value = "text",
        value_parser = parse_format
    )]
    pub format: OutputFormat,

    /// Write output to a file instead of stdout
    #[arg(long, global = true, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Directory for the audit log and graph database
    #[arg(long, global = true, value_name = "DIR", default_value = ".froot")]
    pub state_dir: PathBuf,

    /// Do not write audit records
    #[arg(long, global = true)]
    pub no_audit: bool,

    /// Do not write to the attack graph
    #[arg(long, global = true)]
    pub no_graph: bool,

    /// Show verbose diagnostics
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Disable colored output (accepted for compatibility; output is plain text)
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Preview actions without sending network traffic
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Confirm state-changing or destructive actions
    #[arg(long, global = true)]
    pub yes: bool,
}

impl GlobalOpts {
    pub fn engine_config(&self) -> EngineConfig {
        EngineConfig {
            state_dir: self.state_dir.clone(),
            no_audit: self.no_audit,
            no_graph: self.no_graph,
            assume_yes: self.yes,
            dry_run: self.dry_run,
            verbose: self.verbose,
        }
    }
}
