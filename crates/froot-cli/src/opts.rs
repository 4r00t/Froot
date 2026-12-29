use std::path::PathBuf;

use clap::Args;
use froot_core::{EngineConfig, OutputFormat};
use froot_web::WebConfig;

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

/// Authentication and transport options shared by every `web` command.
#[derive(Debug, Clone, Args)]
pub struct WebOpts {
    /// Cookie header value (repeatable; joined with '; ')
    #[arg(long, value_name = "COOKIE")]
    pub cookie: Vec<String>,

    /// Bearer token added as Authorization: Bearer <TOKEN>
    #[arg(long, value_name = "TOKEN")]
    pub bearer_token: Option<String>,

    /// API key value sent in --api-key-header
    #[arg(long, value_name = "KEY")]
    pub api_key: Option<String>,

    /// Header name used for --api-key
    #[arg(long, default_value = "X-API-Key", value_name = "NAME")]
    pub api_key_header: String,

    /// Custom request header in 'Name: Value' form (repeatable)
    #[arg(long, value_name = "NAME: VALUE")]
    pub header: Vec<String>,

    /// Send requests through an HTTP(S) proxy
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,

    /// Accept invalid TLS certificates
    #[arg(long)]
    pub insecure: bool,

    /// Request timeout in seconds
    #[arg(long, default_value_t = 15, value_name = "SECS")]
    pub timeout: u64,

    /// Follow HTTP redirects (default)
    #[arg(long, overrides_with = "no_follow_redirects")]
    pub follow_redirects: bool,

    /// Do not follow HTTP redirects
    #[arg(long, overrides_with = "follow_redirects")]
    pub no_follow_redirects: bool,

    /// Minimum delay between request starts in milliseconds
    #[arg(long, default_value_t = 0, value_name = "MS")]
    pub rate: u64,

    /// Maximum concurrent requests for discovery/fuzzing
    #[arg(long, default_value_t = 5, value_name = "N")]
    pub threads: usize,

    /// Retry failed requests this many times
    #[arg(long, default_value_t = 1, value_name = "N")]
    pub retries: u32,

    /// Exclude URLs whose path starts with this prefix (repeatable)
    #[arg(long = "exclude-path", value_name = "PREFIX")]
    pub exclude_path: Vec<String>,

    /// Exclude this host and its subdomains (repeatable)
    #[arg(long = "exclude-host", value_name = "HOST")]
    pub exclude_host: Vec<String>,
}

impl WebOpts {
    pub fn to_config(&self) -> WebConfig {
        WebConfig {
            headers: self.header.clone(),
            cookies: self.cookie.clone(),
            bearer_token: self.bearer_token.clone(),
            api_key: self.api_key.clone(),
            api_key_header: self.api_key_header.clone(),
            user_agent: WebConfig::default().user_agent,
            timeout_secs: self.timeout,
            proxy: self.proxy.clone(),
            insecure: self.insecure,
            follow_redirects: !self.no_follow_redirects,
            max_redirects: 5,
            rate_ms: self.rate,
            threads: self.threads.max(1),
            retries: self.retries,
            exclude_paths: self.exclude_path.clone(),
            exclude_hosts: self.exclude_host.clone(),
        }
    }
}
