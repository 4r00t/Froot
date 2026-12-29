use std::collections::HashSet;

use async_trait::async_trait;
use froot_core::{
    CoreError, Edge, Finding, Impact, Module, ModuleContext, ModuleMeta, ModuleResult, Node,
    OptionSpec, Phase, ReportLine, ReportSection, Severity,
};
use serde_json::json;

use crate::client::{HttpResponse, WebClient, WebConfig};
use crate::crawl::{crawl, CrawlConfig, CrawlReport};
use crate::discover::{discover, DiscoverConfig, DiscoverReport};
use crate::fingerprint::{fingerprint, FingerprintReport};
use crate::fuzz::{fuzz, FuzzConfig, FuzzReport};
use crate::headers::{analyze_headers, HeaderReport};
use crate::params::{discover_params, ParamsConfig, ParamsReport};
use crate::scan::{run_scan, ScanConfig, ScanReport};
use crate::tls::{inspect_tls, TlsReport};

fn option(name: &str, description: &str, required: bool) -> OptionSpec {
    OptionSpec::new(name, description, required)
}

fn build_client(config: &WebConfig) -> Result<WebClient, CoreError> {
    WebClient::new(config.clone()).map_err(Into::into)
}

fn web_node(url: &str, properties: serde_json::Value) -> Node {
    Node {
        id: format!("web:{url}"),
        kind: "web".to_string(),
        label: url.to_string(),
        properties,
    }
}

fn dry_run_result(target: &str, action: &str) -> ModuleResult {
    ModuleResult {
        summary: format!("would {action} for {target}"),
        findings: Vec::new(),
        nodes: Vec::new(),
        edges: Vec::new(),
        data: json!({ "url": target, "dry_run": true }),
        suggestions: Vec::new(),
        sections: vec![ReportSection {
            title: "DRY RUN".to_string(),
            lines: vec![ReportLine::new(format!("would {action} for {target}"))],
        }],
    }
}

pub struct WebFingerprintModule {
    config: WebConfig,
}

impl WebFingerprintModule {
    pub fn new(config: WebConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Module for WebFingerprintModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.fingerprint".to_string(),
            summary: "Fetch a URL and identify servers, frameworks, CMS, and JavaScript libraries"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "URL to fingerprint", true),
                option("--timeout <SECS>", "Request timeout in seconds", false),
                option("--insecure", "Accept invalid TLS certificates", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let response = client.get(&ctx.target).await?;
        Ok(fingerprint_result(&ctx.target, &response))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "fingerprint"))
    }
}

pub fn fingerprint_result(target: &str, response: &HttpResponse) -> ModuleResult {
    let report = fingerprint(response);
    fingerprint_module_result(target, &report)
}

fn fingerprint_module_result(target: &str, report: &FingerprintReport) -> ModuleResult {
    let mut nodes = vec![web_node(
        &report.url,
        json!({
            "status": report.status,
            "title": report.title,
            "server": report.server,
            "technologies": report.technologies.iter().map(|tech| &tech.name).collect::<Vec<_>>(),
        }),
    )];
    let mut edges = Vec::new();
    for tech in &report.technologies {
        let tech_id = format!(
            "technology:{}",
            tech.name.to_ascii_lowercase().replace(' ', "-")
        );
        nodes.push(Node {
            id: tech_id.clone(),
            kind: "technology".to_string(),
            label: tech.name.clone(),
            properties: json!({
                "name": tech.name,
                "category": tech.category,
                "evidence": tech.evidence,
            }),
        });
        edges.push(Edge {
            from: format!("web:{}", report.url),
            to: tech_id,
            kind: "uses_technology".to_string(),
            properties: json!({}),
        });
    }

    let mut lines = vec![
        ReportLine::new(format!("URL: {}", report.url)),
        ReportLine::new(format!("Status: {}", report.status)),
    ];
    if let Some(title) = &report.title {
        lines.push(ReportLine::new(format!("Title: {title}")));
    }
    if let Some(server) = &report.server {
        lines.push(ReportLine::new(format!("Server: {server}")));
    }
    if let Some(powered) = &report.powered_by {
        lines.push(ReportLine::new(format!("X-Powered-By: {powered}")));
    }
    if let Some(generator) = &report.generator {
        lines.push(ReportLine::new(format!("Generator: {generator}")));
    }
    if report.technologies.is_empty() {
        lines.push(ReportLine::new("No technologies identified"));
    } else {
        for tech in &report.technologies {
            lines.push(ReportLine::new(format!(
                "{} [{}] — {}",
                tech.name, tech.category, tech.evidence
            )));
        }
    }

    let suggestions = report
        .technologies
        .iter()
        .filter(|tech| tech.category == "cms")
        .map(|tech| {
            format!(
                "Identified {} on {} — review its version, plugins, and exposed admin paths",
                tech.name, report.url
            )
        })
        .collect::<Vec<_>>();

    ModuleResult {
        summary: format!(
            "Fingerprinted {}: {} technology(ies) detected",
            if target.is_empty() {
                &report.url
            } else {
                target
            },
            report.technologies.len()
        ),
        findings: Vec::new(),
        nodes,
        edges,
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections: vec![ReportSection {
            title: "FINGERPRINT".to_string(),
            lines,
        }],
    }
}

pub struct WebHeadersModule {
    config: WebConfig,
}

impl WebHeadersModule {
    pub fn new(config: WebConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Module for WebHeadersModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.headers".to_string(),
            summary: "Fetch a URL and audit HTTP security headers and cookie attributes"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "URL whose headers should be audited", true),
                option("--timeout <SECS>", "Request timeout in seconds", false),
                option("--insecure", "Accept invalid TLS certificates", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let response = client.get(&ctx.target).await?;
        let tls = response.url.starts_with("https://");
        let report = analyze_headers(&response, tls);
        Ok(headers_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "audit headers"))
    }
}

pub fn headers_result(target: &str, response: &HttpResponse) -> ModuleResult {
    let tls = response.url.starts_with("https://");
    let report = analyze_headers(response, tls);
    headers_module_result(target, &report)
}

fn headers_module_result(target: &str, report: &HeaderReport) -> ModuleResult {
    let headers_json = report
        .raw_headers
        .iter()
        .map(|(name, value)| (name.clone(), json!(value)))
        .collect::<serde_json::Map<String, serde_json::Value>>();

    let nodes = vec![web_node(
        &report.url,
        json!({
            "status": report.status,
            "headers": headers_json,
        }),
    )];

    let mut header_lines = Vec::new();
    for check in &report.checks {
        let text = match (&check.value, &check.note) {
            (Some(value), Some(note)) => format!("{}: {value} — {note}", check.name),
            (Some(value), None) => format!("{}: {value}", check.name),
            (None, Some(note)) => format!("{}: MISSING — {note}", check.name),
            (None, None) => format!("{}: MISSING", check.name),
        };
        let mut line = ReportLine::new(text);
        if !check.present {
            line = line.with_severity(Severity::Low);
        }
        header_lines.push(line);
    }

    let mut sections = vec![ReportSection {
        title: "HEADERS".to_string(),
        lines: header_lines,
    }];
    if !report.cookies.is_empty() {
        let lines = report
            .cookies
            .iter()
            .map(|cookie| {
                let flags = format!(
                    "Secure={}, HttpOnly={}, SameSite={}",
                    cookie.secure,
                    cookie.http_only,
                    cookie.same_site.as_deref().unwrap_or("missing")
                );
                let mut line = ReportLine::new(format!("{} ({flags})", cookie.name));
                if !cookie.issues.is_empty() {
                    line = line
                        .with_severity(Severity::Low)
                        .with_children(vec![ReportLine::new(cookie.issues.join("; "))]);
                }
                line
            })
            .collect();
        sections.push(ReportSection {
            title: "COOKIES".to_string(),
            lines,
        });
    }

    let suggestions = if report.findings.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Review {} header finding(s) for {} and fix the missing or weak security headers",
            report.findings.len(),
            report.url
        )]
    };

    let mut findings = report.findings.clone();
    findings.sort_by_key(|finding| std::cmp::Reverse(severity_rank(finding.severity)));

    ModuleResult {
        summary: format!(
            "Audited headers for {}: {} finding(s), {} cookie(s)",
            if target.is_empty() {
                &report.url
            } else {
                target
            },
            report.findings.len(),
            report.cookies.len()
        ),
        findings,
        nodes,
        edges: Vec::new(),
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections,
    }
}

pub struct WebTlsModule {
    config: WebConfig,
}

impl WebTlsModule {
    pub fn new(config: WebConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Module for WebTlsModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.tls".to_string(),
            summary: "Inspect a TLS endpoint's protocol, cipher suite, and certificate".to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "HTTPS URL to inspect", true),
                option("--timeout <SECS>", "Connection timeout in seconds", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let report = inspect_tls(&ctx.target, self.config.timeout_secs).await?;
        Ok(tls_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "inspect TLS"))
    }
}

pub fn tls_result(target: &str, report: &TlsReport) -> ModuleResult {
    tls_module_result(target, report)
}

fn tls_module_result(target: &str, report: &TlsReport) -> ModuleResult {
    let tls_id = format!("tls:{}:{}", report.host, report.port);
    let nodes = vec![
        web_node(
            &report.url,
            json!({ "tls": tls_id, "host": report.host, "port": report.port }),
        ),
        Node {
            id: tls_id.clone(),
            kind: "tls".to_string(),
            label: format!("{}:{}", report.host, report.port),
            properties: json!({
                "version": report.version,
                "cipher": report.cipher,
                "subject": report.subject,
                "issuer": report.issuer,
                "not_before": report.not_before,
                "not_after": report.not_after,
                "sans": report.sans,
            }),
        },
    ];
    let edges = vec![Edge {
        from: format!("web:{}", report.url),
        to: tls_id,
        kind: "has_tls".to_string(),
        properties: json!({}),
    }];

    let mut lines = vec![
        ReportLine::new(format!("Host: {}:{}", report.host, report.port)),
        ReportLine::new(format!(
            "Protocol: {}",
            report.version.as_deref().unwrap_or("unknown")
        )),
        ReportLine::new(format!(
            "Cipher: {}",
            report.cipher.as_deref().unwrap_or("unknown")
        )),
    ];
    if let Some(alpn) = &report.alpn {
        lines.push(ReportLine::new(format!("ALPN: {alpn}")));
    }
    lines.push(ReportLine::new(format!(
        "Certificate chain: {} certificate(s)",
        report.cert_count
    )));
    if let Some(subject) = &report.subject {
        lines.push(ReportLine::new(format!("Subject: {subject}")));
    }
    if let Some(issuer) = &report.issuer {
        lines.push(ReportLine::new(format!("Issuer: {issuer}")));
    }
    if let Some(not_before) = &report.not_before {
        lines.push(ReportLine::new(format!("Valid from: {not_before}")));
    }
    if let Some(not_after) = &report.not_after {
        lines.push(ReportLine::new(format!("Valid until: {not_after}")));
    }
    if !report.sans.is_empty() {
        lines.push(ReportLine::new(format!("SANs: {}", report.sans.join(", "))));
    }
    lines.push(ReportLine::new(format!(
        "Hostname matches certificate: {}",
        report.hostname_matches
    )));

    let suggestions = if report.findings.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Review {} TLS finding(s) for {}",
            report.findings.len(),
            target
        )]
    };

    ModuleResult {
        summary: format!(
            "Inspected TLS for {}: {}, {} finding(s)",
            target,
            report.version.as_deref().unwrap_or("unknown protocol"),
            report.findings.len()
        ),
        findings: report.findings.clone(),
        nodes,
        edges,
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections: vec![ReportSection {
            title: "TLS".to_string(),
            lines,
        }],
    }
}

pub struct WebCrawlModule {
    config: WebConfig,
    crawl: CrawlConfig,
}

impl WebCrawlModule {
    pub fn new(config: WebConfig) -> Self {
        Self {
            config,
            crawl: CrawlConfig::default(),
        }
    }

    pub fn with_crawl(mut self, crawl: CrawlConfig) -> Self {
        self.crawl = crawl;
        self
    }
}

#[async_trait]
impl Module for WebCrawlModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.crawl".to_string(),
            summary:
                "Crawl a site within the same host, extracting pages, links, scripts, and forms"
                    .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "Starting URL to crawl", true),
                option(
                    "--max-pages <N>",
                    "Maximum pages to fetch (default: 20)",
                    false,
                ),
                option("--max-depth <N>", "Maximum link depth (default: 2)", false),
                option(
                    "--exclude-host <HOST>",
                    "Host to exclude (repeatable)",
                    false,
                ),
                option(
                    "--exclude-path <PREFIX>",
                    "Path prefix to exclude (repeatable)",
                    false,
                ),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let report = crawl(&client, &ctx.target, &self.crawl).await?;
        Ok(crawl_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "crawl"))
    }
}

pub fn crawl_result(target: &str, report: &CrawlReport) -> ModuleResult {
    crawl_module_result(target, report)
}

fn crawl_module_result(target: &str, report: &CrawlReport) -> ModuleResult {
    let mut nodes = Vec::new();
    let mut seen_nodes = HashSet::new();
    let mut findings = Vec::new();

    for page in &report.pages {
        if seen_nodes.insert(page.url.clone()) {
            nodes.push(web_node(
                &page.url,
                json!({
                    "status": page.status,
                    "title": page.title,
                    "content_type": page.content_type,
                    "depth": page.depth,
                    "error": page.error,
                }),
            ));
        }
    }
    // Add edges after all nodes are known so queued-but-unfetched links are ignored.
    let mut edges = Vec::new();
    for page in &report.pages {
        for link in &page.outgoing {
            if seen_nodes.contains(link)
                && !edges.iter().any(|edge: &Edge| {
                    edge.from == format!("web:{}", page.url) && edge.to == format!("web:{link}")
                })
            {
                edges.push(Edge {
                    from: format!("web:{}", page.url),
                    to: format!("web:{link}"),
                    kind: "links_to".to_string(),
                    properties: json!({}),
                });
            }
        }
    }

    for (index, form) in report.forms.iter().enumerate() {
        let form_id = format!("web_form:{index}:{}", report.start_url);
        nodes.push(Node {
            id: form_id.clone(),
            kind: "web_form".to_string(),
            label: form.action.clone(),
            properties: json!({
                "action": form.action,
                "method": form.method,
                "inputs": form.inputs,
                "has_password": form.has_password,
            }),
        });
        edges.push(Edge {
            from: format!("web:{}", report.start_url),
            to: form_id,
            kind: "has_form".to_string(),
            properties: json!({}),
        });
        if form.has_password
            && report
                .pages
                .iter()
                .any(|page| page.url.starts_with("http://"))
        {
            findings.push(Finding {
                title: "Password form served over plain HTTP".to_string(),
                severity: Severity::Medium,
                description: format!(
                    "A password form (action '{}') was discovered on an HTTP page.",
                    form.action
                ),
                evidence: Some(report.start_url.clone()),
            });
        }
    }

    let page_lines = report
        .pages
        .iter()
        .map(|page| {
            let mut text = match page.status {
                Some(status) => format!("{}: HTTP {status}", page.url),
                None => format!("{}: request failed", page.url),
            };
            if let Some(title) = &page.title {
                text.push_str(&format!(" — {title}"));
            }
            if let Some(error) = &page.error {
                text.push_str(&format!(" — {error}"));
            }
            ReportLine::new(text)
        })
        .collect::<Vec<_>>();
    let mut sections = vec![ReportSection {
        title: "PAGES".to_string(),
        lines: page_lines,
    }];
    if !report.forms.is_empty() {
        sections.push(ReportSection {
            title: "FORMS".to_string(),
            lines: report
                .forms
                .iter()
                .map(|form| {
                    ReportLine::new(format!(
                        "{} {} — inputs: {}",
                        form.method.to_uppercase(),
                        form.action,
                        if form.inputs.is_empty() {
                            "(none)".to_string()
                        } else {
                            form.inputs.join(", ")
                        }
                    ))
                })
                .collect(),
        });
    }
    if !report.scripts.is_empty() {
        sections.push(ReportSection {
            title: "SCRIPTS".to_string(),
            lines: report
                .scripts
                .iter()
                .map(|script| ReportLine::new(script.clone()))
                .collect(),
        });
    }

    let suggestions = if report.forms.is_empty() && report.scripts.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Crawl found {} form(s) and {} script(s) on {} — review them with the relevant web modules",
            report.forms.len(),
            report.scripts.len(),
            if target.is_empty() {
                &report.start_url
            } else {
                target
            }
        )]
    };

    ModuleResult {
        summary: format!(
            "Crawled {} page(s): {} unique link(s), {} form(s), {} script(s)",
            report.pages.len(),
            report.links.len(),
            report.forms.len(),
            report.scripts.len()
        ),
        findings,
        nodes,
        edges,
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections,
    }
}

pub struct WebDiscoverModule {
    config: WebConfig,
    discover: DiscoverConfig,
}

impl WebDiscoverModule {
    pub fn new(config: WebConfig, words: Vec<String>) -> Self {
        Self {
            config,
            discover: DiscoverConfig {
                words,
                method: "GET".to_string(),
            },
        }
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.discover.method = method.into();
        self
    }
}

#[async_trait]
impl Module for WebDiscoverModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.discover".to_string(),
            summary: "Probe a URL with a wordlist to find hidden paths, exposing sensitive files and endpoints".to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "Base URL to discover paths under", true),
                option("-w, --wordlist <FILE>", "Wordlist file (defaults to built-in common paths)", false),
                option("--method <METHOD>", "HTTP method to use (default: GET)", false),
                option("--threads <N>", "Maximum concurrent requests", false),
                option("--exclude-path <PREFIX>", "Path prefix to exclude (repeatable)", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let report = discover(&client, &ctx.target, &self.discover).await?;
        Ok(discover_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "discover paths"))
    }
}

pub fn discover_result(target: &str, report: &DiscoverReport) -> ModuleResult {
    discover_module_result(target, report)
}

fn discover_module_result(target: &str, report: &DiscoverReport) -> ModuleResult {
    let base_url = report.base_url.clone();
    let mut nodes = vec![web_node(
        &base_url,
        json!({
            "baseline_status": report.baseline_status,
            "baseline_length": report.baseline_length,
        }),
    )];
    let mut edges = Vec::new();
    let mut lines = Vec::new();
    for result in &report.results {
        let path_id = format!("web_path:{}", result.url);
        nodes.push(Node {
            id: path_id.clone(),
            kind: "web_path".to_string(),
            label: result.path.clone(),
            properties: json!({
                "path": result.path,
                "status": result.status,
                "length": result.length,
                "title": result.title,
                "redirect": result.redirect,
            }),
        });
        edges.push(Edge {
            from: format!("web:{base_url}"),
            to: path_id,
            kind: "has_path".to_string(),
            properties: json!({}),
        });
        let mut text = format!(
            "{}: HTTP {} ({} bytes)",
            result.path, result.status, result.length
        );
        if let Some(title) = &result.title {
            text.push_str(&format!(" — {title}"));
        }
        if let Some(redirect) = &result.redirect {
            text.push_str(&format!(" -> {redirect}"));
        }
        lines.push(ReportLine::new(text));
    }
    if lines.is_empty() {
        lines.push(ReportLine::new("No new paths discovered"));
    }
    let mut findings = report.findings.clone();
    findings.sort_by_key(|finding| std::cmp::Reverse(severity_rank(finding.severity)));
    let suggestions = if report.findings.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Review {} exposed sensitive path(s) on {}",
            report.findings.len(),
            if target.is_empty() { &base_url } else { target }
        )]
    };

    ModuleResult {
        summary: format!(
            "Discovered {} path(s) under {} (baseline HTTP {})",
            report.results.len(),
            base_url,
            report
                .baseline_status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ),
        findings,
        nodes,
        edges,
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections: vec![ReportSection {
            title: "DISCOVERY".to_string(),
            lines,
        }],
    }
}

pub struct WebParamsModule {
    config: WebConfig,
    params: ParamsConfig,
}

impl WebParamsModule {
    pub fn new(config: WebConfig, words: Vec<String>) -> Self {
        Self {
            config,
            params: ParamsConfig {
                words,
                method: "GET".to_string(),
            },
        }
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.params.method = method.into();
        self
    }
}

#[async_trait]
impl Module for WebParamsModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.params".to_string(),
            summary: "Discover hidden query parameters by comparing baseline and probe responses"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "URL to probe for hidden query parameters", true),
                option(
                    "-w, --wordlist <FILE>",
                    "Parameter wordlist file (defaults to built-in common names)",
                    false,
                ),
                option(
                    "--method <METHOD>",
                    "HTTP method to use (default: GET)",
                    false,
                ),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let report = discover_params(&client, &ctx.target, &self.params).await?;
        Ok(params_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "discover parameters"))
    }
}

pub fn params_result(target: &str, report: &ParamsReport) -> ModuleResult {
    params_module_result(target, report)
}

fn params_module_result(target: &str, report: &ParamsReport) -> ModuleResult {
    let nodes = vec![web_node(
        &report.url,
        json!({
            "baseline_status": report.baseline_status,
            "baseline_length": report.baseline_length,
            "dynamic": report.dynamic,
        }),
    )];
    let mut lines = report
        .results
        .iter()
        .map(|result| {
            ReportLine::new(format!(
                "{}: {} — {}",
                result.name,
                result.reasons.join("; "),
                result.url
            ))
        })
        .collect::<Vec<_>>();
    if lines.is_empty() {
        lines.push(ReportLine::new("No hidden parameters detected"));
    }
    let mut findings = report.findings.clone();
    findings.sort_by_key(|finding| std::cmp::Reverse(severity_rank(finding.severity)));
    let suggestions = if report.results.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Review {} accepted query parameter(s) on {} with the relevant testing modules",
            report.results.len(),
            if target.is_empty() {
                &report.url
            } else {
                target
            }
        )]
    };
    ModuleResult {
        summary: format!(
            "Discovered {} query parameter(s) on {} (baseline HTTP {}, {} bytes{})",
            report.results.len(),
            report.url,
            report.baseline_status,
            report.baseline_length,
            if report.dynamic { ", dynamic page" } else { "" }
        ),
        findings,
        nodes,
        edges: Vec::new(),
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections: vec![ReportSection {
            title: "PARAMETERS".to_string(),
            lines,
        }],
    }
}

pub struct WebFuzzModule {
    config: WebConfig,
    fuzz: FuzzConfig,
}

impl WebFuzzModule {
    pub fn new(config: WebConfig, fuzz_config: FuzzConfig) -> Self {
        Self {
            config,
            fuzz: fuzz_config,
        }
    }
}

#[async_trait]
impl Module for WebFuzzModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.fuzz".to_string(),
            summary: "Send bounded fuzz requests replacing FUZZ in the URL, body, and headers"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option(
                    "TARGET",
                    "URL template containing the FUZZ placeholder",
                    true,
                ),
                option("-w, --wordlist <FILE>", "Wordlist file (required)", true),
                option("--method <METHOD>", "HTTP method (default: GET)", false),
                option(
                    "--body <BODY>",
                    "Request body template containing FUZZ",
                    false,
                ),
                option("--content-type <TYPE>", "Content-Type for --body", false),
                option(
                    "--filter-status <LIST>",
                    "Comma-separated status codes to hide",
                    false,
                ),
                option(
                    "--filter-size <LIST>",
                    "Comma-separated response sizes to hide",
                    false,
                ),
                option("--threads <N>", "Maximum concurrent requests", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let report = fuzz(&client, &ctx.target, &self.fuzz).await?;
        Ok(fuzz_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "fuzz"))
    }
}

pub fn fuzz_result(template: &str, report: &FuzzReport) -> ModuleResult {
    fuzz_module_result(template, report)
}

fn fuzz_module_result(template: &str, report: &FuzzReport) -> ModuleResult {
    let nodes = vec![web_node(
        template,
        json!({
            "method": report.method,
            "total": report.total,
            "returned": report.results.len(),
        }),
    )];
    let mut lines = report
        .results
        .iter()
        .map(|result| {
            let mut text = match result.status {
                Some(status) => {
                    format!("{}: HTTP {} ({} bytes)", result.word, status, result.length)
                }
                None => format!("{}: request failed", result.word),
            };
            if let Some(title) = &result.title {
                text.push_str(&format!(" — {title}"));
            }
            if let Some(location) = &result.location {
                text.push_str(&format!(" -> {location}"));
            }
            if let Some(error) = &result.error {
                text.push_str(&format!(" — {error}"));
            }
            ReportLine::new(text)
        })
        .collect::<Vec<_>>();
    if lines.is_empty() {
        lines.push(ReportLine::new("No responses matched the filters"));
    }
    let suggestions = if report.results.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Review {} fuzz response(s) for {} and investigate interesting status codes or sizes",
            report.results.len(),
            template
        )]
    };
    ModuleResult {
        summary: format!(
            "Fuzzed {}: {} request(s) sent, {} result(s) shown",
            template,
            report.total,
            report.results.len()
        ),
        findings: Vec::new(),
        nodes,
        edges: Vec::new(),
        data: serde_json::to_value(report).unwrap_or(json!(null)),
        suggestions,
        sections: vec![ReportSection {
            title: "FUZZ RESULTS".to_string(),
            lines,
        }],
    }
}

pub struct WebScanModule {
    config: WebConfig,
    scan: ScanConfig,
}

impl WebScanModule {
    pub fn new(config: WebConfig, scan: ScanConfig) -> Self {
        Self { config, scan }
    }
}

#[async_trait]
impl Module for WebScanModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta {
            id: "web.scan".to_string(),
            summary: "Safe web recon sweep: fingerprint, headers, TLS, bounded crawl, and content discovery"
                .to_string(),
            phase: Phase::Recon,
            impact: Impact::ReadOnly,
            options: vec![
                option("TARGET", "URL to scan", true),
                option("--max-pages <N>", "Maximum crawl pages (default: 10)", false),
                option("--max-depth <N>", "Maximum crawl depth (default: 2)", false),
                option("-w, --wordlist <FILE>", "Content discovery wordlist (defaults to built-in list)", false),
                option("--no-discover", "Skip content discovery", false),
            ],
        }
    }

    async fn run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        let client = build_client(&self.config)?;
        let report = run_scan(&client, &ctx.target, &self.scan).await?;
        Ok(scan_module_result(&ctx.target, &report))
    }

    async fn dry_run(&self, ctx: &ModuleContext) -> Result<ModuleResult, CoreError> {
        Ok(dry_run_result(&ctx.target, "run web scan"))
    }
}

pub fn scan_result(target: &str, report: &ScanReport) -> ModuleResult {
    scan_module_result(target, report)
}

fn scan_module_result(target: &str, report: &ScanReport) -> ModuleResult {
    let mut parts = vec![
        fingerprint_module_result(target, &report.fingerprint),
        headers_module_result(target, &report.headers),
    ];
    if let Some(tls) = &report.tls {
        parts.push(tls_module_result(target, tls));
    }
    parts.push(crawl_module_result(target, &report.crawl));
    if let Some(discover) = &report.discover {
        parts.push(discover_module_result(target, discover));
    }

    let mut nodes = Vec::new();
    let mut node_ids = HashSet::new();
    let mut edges = Vec::new();
    let mut edge_keys = HashSet::new();
    let mut findings = Vec::new();
    let mut finding_keys = HashSet::new();
    let mut suggestions = Vec::new();
    let mut suggestion_seen = HashSet::new();
    let mut sections = Vec::new();
    for part in parts {
        for node in part.nodes {
            if node_ids.insert(node.id.clone()) {
                nodes.push(node);
            }
        }
        for edge in part.edges {
            let key = format!("{}|{}|{}", edge.from, edge.to, edge.kind);
            if edge_keys.insert(key) {
                edges.push(edge);
            }
        }
        for finding in part.findings {
            let key = format!(
                "{}|{}|{:?}",
                finding.title, finding.description, finding.evidence
            );
            if finding_keys.insert(key) {
                findings.push(finding);
            }
        }
        for suggestion in part.suggestions {
            if suggestion_seen.insert(suggestion.clone()) {
                suggestions.push(suggestion);
            }
        }
        for section in part.sections {
            if !section.lines.is_empty() {
                sections.push(section);
            }
        }
    }
    findings.sort_by_key(|finding| std::cmp::Reverse(severity_rank(finding.severity)));

    let discovered = report
        .discover
        .as_ref()
        .map(|report| report.results.len())
        .unwrap_or(0);
    let data = json!({
        "fingerprint": &report.fingerprint,
        "headers": &report.headers,
        "tls": &report.tls,
        "crawl": &report.crawl,
        "discover": &report.discover,
    });

    ModuleResult {
        summary: format!(
            "Scanned {}: {} technology(ies), {} page(s), {} discovered path(s), {} finding(s)",
            if target.is_empty() {
                &report.fingerprint.url
            } else {
                target
            },
            report.fingerprint.technologies.len(),
            report.crawl.pages.len(),
            discovered,
            findings.len()
        ),
        findings,
        nodes,
        edges,
        data,
        suggestions,
        sections,
    }
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}
