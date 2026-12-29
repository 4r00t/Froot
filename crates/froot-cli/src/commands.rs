use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::opts::GlobalOpts;

const TOP_AFTER_HELP: &str = "\
Examples:
  froot core doctor
  froot core demo
  froot netscan 10.0.0.5 -sV -sC -Pn
  froot netscan 10.0.0.5 --follow --dry-run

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

    /// Scan a host with nmap, parse findings, and suggest next steps
    #[command(
        name = "netscan",
        long_about = "Run nmap against a host, parse open ports, services, and NSE script output, \
write graph nodes, report findings and next-step suggestions, and optionally probe discovered \
HTTP/HTTPS services with --follow. Nmap options are passed through verbatim: -sV, -sC, -Pn, \
-p, --script, -A, and so on.",
        after_long_help = "\
Examples:
  froot netscan 10.0.0.5
  froot netscan 10.0.0.5 -sV -sC -Pn
  froot netscan app.lab.local -p 80,443,8000-8100 -sV
  froot netscan 10.0.0.5 -sV -sC -Pn --follow
  froot netscan 10.0.0.5 -sV --dry-run
  froot --format json --state-dir /tmp/froot netscan 10.0.0.5 -sV -sC

Nmap options:
  Options after TARGET are passed directly to nmap (-sV, -sC, -Pn, -p, --script, ...).
  Froot always adds '-oX -' and terminates with '--' before TARGET.
  Output options (-oX, -oN, -oG, -oA, -oS) and '--' are rejected.
  Use --dry-run to print the exact nmap command without running it.

Safety:
  Impact: READ_ONLY (nmap discovery plus optional HTTP GET probes with --follow)
  NSE scripts (-sC, --script) are noisier and may be slower.
  Every run writes one audit record and graph nodes under .froot/ unless disabled.

Exit codes:
  0  scan completed
  1  nmap failed, was not found, or an argument was rejected
  2  invalid command line
  3  confirmation required (not used by this read-only command)"
    )]
    Netscan(NetScanArgs),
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

#[derive(Debug, Args)]
pub struct NetScanArgs {
    /// Host name or IP address to scan
    pub target: String,

    /// Nmap options passed through verbatim (for example -sV -sC -Pn -p 80,443)
    #[arg(allow_hyphen_values = true, num_args = 0.., value_name = "NMAP_ARGS")]
    pub nmap_args: Vec<String>,

    /// After scanning, safely HTTP-probe discovered HTTP/HTTPS services
    #[arg(long)]
    pub follow: bool,

    /// Abort the scan after this many seconds
    #[arg(long, default_value_t = 300, value_name = "SECS")]
    pub timeout: u64,

    /// Use a specific nmap binary instead of 'nmap' from PATH
    #[arg(long, value_name = "PATH")]
    pub nmap_path: Option<PathBuf>,
}
