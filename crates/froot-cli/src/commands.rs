use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::opts::GlobalOpts;

const TOP_AFTER_HELP: &str = "\
Examples:
  froot core doctor
  froot core demo
  froot net scan 10.0.0.5 --service

Exit codes:
  0  success
  1  runtime error
  2  invalid command line
  3  confirmation required (pass --yes or --dry-run)

State:
  Audit records and graph nodes are written under .froot/ by default.
  Use --state-dir DIR to move them, or --no-audit / --no-graph to disable them.";

#[derive(Debug, Parser)]
#[command(
    name = "froot",
    version,
    about = "Froot — offensive security toolkit (Rust)",
    long_about = "Froot is a modular security assessment toolkit. This build contains the shared \
core and the network scanning domain; web and AD domains plug into the same core.",
    after_long_help = TOP_AFTER_HELP
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOpts,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Shared core diagnostics and self-test commands
    Core {
        #[command(subcommand)]
        command: CoreCommand,
    },

    /// Network scanning domain (nmap-backed)
    Net {
        #[command(subcommand)]
        command: NetCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum CoreCommand {
    /// Verify state directory, audit log, graph, registry, and nmap availability
    #[command(
        long_about = "Check that the local Froot state (audit log and SQLite graph) is usable, \
list the registered modules, and report whether nmap is available for network scans.",
        after_long_help = "\
Examples:
  froot core doctor
  froot --state-dir /tmp/froot-state core doctor
  froot --format json core doctor

Safety:
  Impact: READ_ONLY (creates the state directory if needed and checks writability)

Exit codes:
  0  all required checks passed (a missing nmap is reported as a warning)
  1  a required state check failed"
    )]
    Doctor,

    /// Run a built-in sample module through the engine to prove core state works
    #[command(
        long_about = "Run the built-in core.demo module through the full engine. It writes one \
graph node and one audit record so you can verify the core end to end.",
        after_long_help = "\
Examples:
  froot core demo
  froot --state-dir /tmp/froot-state --format json core demo
  froot --dry-run core demo

Safety:
  Impact: READ_ONLY (writes a demo finding and graph node locally)

Exit codes:
  0  demo completed
  1  state or engine error
  3  confirmation required"
    )]
    Demo,
}

#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Scan a host for open ports and services using nmap
    #[command(
        long_about = "Run nmap against a host, parse its XML output, print a summary, and write \
host, port, and service nodes into the shared attack graph.",
        after_long_help = "\
Examples:
  froot net scan 10.0.0.5
  froot net scan app.lab.local --ports 80,443,8000-8100 --service
  froot net scan 10.0.0.5 --dry-run

Safety:
  Impact: READ_ONLY (nmap port/service discovery only)
  Every run writes one audit record and graph nodes under .froot/ unless disabled.

Exit codes:
  0  scan completed
  1  nmap failed or was not found
  2  invalid command line
  3  confirmation required (not used by this read-only command)"
    )]
    Scan(NetScanArgs),
}

#[derive(Debug, Args)]
pub struct NetScanArgs {
    /// Host name or IP address to scan
    pub target: String,

    /// Ports or ranges passed to nmap -p (for example 80,443,8000-8100)
    #[arg(long, short = 'p', value_name = "LIST")]
    pub ports: Option<String>,

    /// Enable nmap service/version detection (-sV)
    #[arg(long)]
    pub service: bool,

    /// Abort the scan after this many seconds
    #[arg(long, default_value_t = 300, value_name = "SECS")]
    pub timeout: u64,

    /// Use a specific nmap binary instead of 'nmap' from PATH
    #[arg(long, value_name = "PATH")]
    pub nmap_path: Option<PathBuf>,
}
