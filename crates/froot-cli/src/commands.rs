use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::opts::{GlobalOpts, WebOpts};

const TOP_AFTER_HELP: &str = "\
Examples:
  froot core doctor
  froot core demo
  froot netscan 10.0.0.5 -sV -sC -Pn
  froot netscan 10.0.0.5 --follow --dry-run
  froot-web web fingerprint https://target
  froot-web web scan https://target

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
core, the network scanning domain, and the native Rust web recon domain; the AD domain plugs into \
the same core later.",
    after_long_help = TOP_AFTER_HELP
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOpts,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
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

    /// Native Rust web reconnaissance and discovery commands
    #[command(
        name = "web",
        long_about = "Native Rust web reconnaissance and discovery: fingerprinting, header audits, \
TLS review, crawling, content and parameter discovery, and bounded fuzzing. All web commands are \
READ_ONLY and accept shared authentication/transport options.",
        after_long_help = "\
Examples:
  froot-web web fingerprint https://target
  froot-web web headers https://target
  froot-web web tls https://target
  froot-web web crawl https://target --max-pages 20
  froot-web web fingerprint https://target --bearer-token TOKEN

Safety:
  Impact: READ_ONLY (sends HTTP requests only; no state-changing payloads)
  Use --dry-run to preview without network traffic.
  Exclusions: --exclude-host, --exclude-path; pacing: --rate, --threads."
    )]
    Web {
        #[command(subcommand)]
        command: WebCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebCommand {
    /// Identify servers, frameworks, CMS, and JavaScript libraries
    #[command(
        name = "fingerprint",
        long_about = "Fetch a URL and identify server software, frameworks, CMS platforms, and \
JavaScript libraries from response headers, cookies, and HTML.",
        after_long_help = "\
Examples:
  froot-web web fingerprint https://target
  froot-web web fingerprint https://target --insecure
  froot-web --dry-run web fingerprint https://target

Safety:
  Impact: READ_ONLY (sends HTTP requests only)"
    )]
    Fingerprint(WebUrlArgs),

    /// Audit HTTP security headers and cookie attributes
    #[command(
        name = "headers",
        long_about = "Fetch a URL and audit security headers (CSP, HSTS, X-Frame-Options, \
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS) and Set-Cookie attributes.",
        after_long_help = "\
Examples:
  froot-web web headers https://target
  froot-web --format json web headers https://target

Safety:
  Impact: READ_ONLY (sends HTTP requests only)"
    )]
    Headers(WebUrlArgs),

    /// Inspect TLS protocol, cipher suite, and certificate details
    #[command(
        name = "tls",
        long_about = "Connect to an HTTPS endpoint and inspect the negotiated TLS protocol, cipher \
suite, ALPN, certificate subject/issuer/validity/SANs, and hostname match.",
        after_long_help = "\
Examples:
  froot-web web tls https://target
  froot-web web tls https://target:8443 --timeout 10

Safety:
  Impact: READ_ONLY (performs a TLS handshake only)"
    )]
    Tls(WebUrlArgs),

    /// Crawl same-host pages and extract links, forms, and scripts
    #[command(
        name = "crawl",
        long_about = "Breadth-first crawl starting at a URL, staying on the same host, bounded by \
--max-pages and --max-depth, extracting pages, links, forms, and script sources.",
        after_long_help = "\
Examples:
  froot-web web crawl https://target
  froot-web web crawl https://target --max-pages 50 --max-depth 3
  froot-web web crawl https://target --exclude-path /logout

Safety:
  Impact: READ_ONLY (HTTP GET requests only)"
    )]
    Crawl(WebCrawlArgs),

    /// Discover hidden paths and files with a wordlist
    #[command(
        name = "discover",
        long_about = "Probe a base URL with a wordlist (or the built-in common-path list) and \
report responses that differ from a soft-404 baseline. Sensitive paths such as .git, .env, \
backups, and config files raise findings.",
        after_long_help = "\
Examples:
  froot-web web discover https://target -w wordlist.txt
  froot-web web discover https://target --threads 10 --rate 100

Safety:
  Impact: READ_ONLY (HTTP GET/HEAD-style probes only)
  Use --exclude-path to avoid sensitive areas such as /logout."
    )]
    Discover(WebDiscoverArgs),

    /// Discover hidden query parameters by comparing responses
    #[command(
        name = "params",
        long_about = "Probe a URL with common parameter names (or a custom wordlist) and compare \
each response with a baseline to detect status, length, reflection, redirect, or cookie changes.",
        after_long_help = "\
Examples:
  froot-web web params https://target/item?id=1
  froot-web web params https://target/search -w params.txt

Safety:
  Impact: READ_ONLY (benign probe value only)"
    )]
    Params(WebParamsArgs),

    /// Send bounded fuzz requests replacing FUZZ in URL, body, and headers
    #[command(
        name = "fuzz",
        long_about = "Replace the FUZZ placeholder in the URL template (and optionally body and \
headers) with each wordlist entry. Responses can be filtered by status code or size.",
        after_long_help = "\
Examples:
  froot-web web fuzz https://target/item/FUZZ -w ids.txt
  froot-web web fuzz https://target/api/FUZZ -w words.txt --method POST --body 'q=FUZZ'
  froot-web web fuzz https://target/FUZZ -w words.txt --filter-status 404 --filter-size 0

Safety:
  Impact: READ_ONLY (bounded request probing; no state-changing payloads)
  Pacing: --threads, --rate; scope: --exclude-host, --exclude-path."
    )]
    Fuzz(WebFuzzArgs),

    /// Safe web recon sweep: fingerprint, headers, TLS, crawl, and discovery
    #[command(
        name = "scan",
        long_about = "Run a safe read-only web recon sweep: fingerprint and header audit on the \
root response, TLS review for HTTPS targets, a bounded same-host crawl, and content discovery.",
        after_long_help = "\
Examples:
  froot-web web scan https://target
  froot-web web scan https://target --max-pages 30 -w paths.txt
  froot-web web scan https://target --no-discover

Safety:
  Impact: READ_ONLY (HTTP requests only; does not run fuzzing or injection checks)"
    )]
    Scan(WebScanArgs),
}

#[derive(Debug, Args)]
pub struct WebDiscoverArgs {
    /// Base URL to discover paths under
    #[arg(value_name = "URL")]
    pub target: String,

    /// Wordlist file (defaults to built-in common paths)
    #[arg(short = 'w', long, value_name = "FILE")]
    pub wordlist: Option<PathBuf>,

    /// HTTP method to use
    #[arg(long, default_value = "GET", value_name = "METHOD")]
    pub method: String,

    #[command(flatten)]
    pub web: WebOpts,
}

#[derive(Debug, Args)]
pub struct WebParamsArgs {
    /// URL to probe for hidden query parameters
    #[arg(value_name = "URL")]
    pub target: String,

    /// Parameter wordlist file (defaults to built-in common names)
    #[arg(short = 'w', long, value_name = "FILE")]
    pub wordlist: Option<PathBuf>,

    /// HTTP method to use
    #[arg(long, default_value = "GET", value_name = "METHOD")]
    pub method: String,

    #[command(flatten)]
    pub web: WebOpts,
}

#[derive(Debug, Args)]
pub struct WebFuzzArgs {
    /// URL template containing the FUZZ placeholder
    #[arg(value_name = "URL")]
    pub target: String,

    /// Wordlist file (required)
    #[arg(short = 'w', long, value_name = "FILE")]
    pub wordlist: PathBuf,

    /// HTTP method to use
    #[arg(long, default_value = "GET", value_name = "METHOD")]
    pub method: String,

    /// Request body template containing FUZZ
    #[arg(long, value_name = "BODY")]
    pub body: Option<String>,

    /// Content-Type header for --body
    #[arg(long, value_name = "TYPE")]
    pub content_type: Option<String>,

    /// Hide responses with these status codes (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "CODE")]
    pub filter_status: Vec<u16>,

    /// Hide responses with these body sizes (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "BYTES")]
    pub filter_size: Vec<usize>,

    #[command(flatten)]
    pub web: WebOpts,
}

#[derive(Debug, Args)]
pub struct WebScanArgs {
    /// Target URL to scan
    #[arg(value_name = "URL")]
    pub target: String,

    /// Content discovery wordlist (defaults to built-in common paths)
    #[arg(short = 'w', long, value_name = "FILE")]
    pub wordlist: Option<PathBuf>,

    /// Maximum number of crawl pages
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub max_pages: usize,

    /// Maximum crawl link depth
    #[arg(long, default_value_t = 2, value_name = "N")]
    pub max_depth: usize,

    /// Skip content discovery
    #[arg(long)]
    pub no_discover: bool,

    #[command(flatten)]
    pub web: WebOpts,
}

#[derive(Debug, Args)]
pub struct WebUrlArgs {
    /// Target URL (http:// or https://)
    #[arg(value_name = "URL")]
    pub target: String,

    #[command(flatten)]
    pub web: WebOpts,
}

#[derive(Debug, Args)]
pub struct WebCrawlArgs {
    /// Starting URL to crawl
    #[arg(value_name = "URL")]
    pub target: String,

    /// Maximum number of pages to fetch
    #[arg(long, default_value_t = 20, value_name = "N")]
    pub max_pages: usize,

    /// Maximum link depth from the starting URL
    #[arg(long, default_value_t = 2, value_name = "N")]
    pub max_depth: usize,

    #[command(flatten)]
    pub web: WebOpts,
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
