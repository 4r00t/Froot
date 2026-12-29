use anyhow::Result;
use froot_core::{render_report, Engine, Module};
use froot_web::crawl::CrawlConfig;
use froot_web::fuzz::FuzzConfig;
use froot_web::scan::ScanConfig;
use froot_web::words::{load_wordlist, DEFAULT_PARAMS, DEFAULT_PATHS};
use froot_web::{
    WebCrawlModule, WebDiscoverModule, WebFingerprintModule, WebFuzzModule, WebHeadersModule,
    WebParamsModule, WebScanModule, WebTlsModule,
};

use crate::commands::{
    WebCrawlArgs, WebDiscoverArgs, WebFuzzArgs, WebParamsArgs, WebScanArgs, WebUrlArgs,
};
use crate::opts::GlobalOpts;
use crate::{block_on, emit};

fn run_module(
    global: &GlobalOpts,
    module_id: &str,
    target: &str,
    module: Box<dyn Module>,
) -> Result<()> {
    let mut engine = Engine::new(global.engine_config())?;
    engine.register(module);
    let report = block_on(engine.run(module_id, target))??;
    let rendered = render_report(&report, global.format)?;
    emit(global, &rendered)
}

pub fn run_fingerprint(global: &GlobalOpts, args: &WebUrlArgs) -> Result<()> {
    let module = WebFingerprintModule::new(args.web.to_config());
    run_module(global, "web.fingerprint", &args.target, Box::new(module))
}

pub fn run_headers(global: &GlobalOpts, args: &WebUrlArgs) -> Result<()> {
    let module = WebHeadersModule::new(args.web.to_config());
    run_module(global, "web.headers", &args.target, Box::new(module))
}

pub fn run_tls(global: &GlobalOpts, args: &WebUrlArgs) -> Result<()> {
    let module = WebTlsModule::new(args.web.to_config());
    run_module(global, "web.tls", &args.target, Box::new(module))
}

pub fn run_crawl(global: &GlobalOpts, args: &WebCrawlArgs) -> Result<()> {
    let module = WebCrawlModule::new(args.web.to_config()).with_crawl(CrawlConfig {
        max_pages: args.max_pages,
        max_depth: args.max_depth,
    });
    run_module(global, "web.crawl", &args.target, Box::new(module))
}

pub fn run_discover(global: &GlobalOpts, args: &WebDiscoverArgs) -> Result<()> {
    let words = load_wordlist(args.wordlist.as_deref(), DEFAULT_PATHS)?;
    let module =
        WebDiscoverModule::new(args.web.to_config(), words).with_method(args.method.clone());
    run_module(global, "web.discover", &args.target, Box::new(module))
}

pub fn run_params(global: &GlobalOpts, args: &WebParamsArgs) -> Result<()> {
    let words = load_wordlist(args.wordlist.as_deref(), DEFAULT_PARAMS)?;
    let module = WebParamsModule::new(args.web.to_config(), words).with_method(args.method.clone());
    run_module(global, "web.params", &args.target, Box::new(module))
}

pub fn run_fuzz(global: &GlobalOpts, args: &WebFuzzArgs) -> Result<()> {
    let words = load_wordlist(Some(&args.wordlist), &[])?;
    let config = args.web.to_config();
    let fuzz = FuzzConfig {
        words,
        method: args.method.clone(),
        body: args.body.clone(),
        content_type: args.content_type.clone(),
        headers: Vec::new(),
        filter_status: args.filter_status.clone(),
        filter_size: args.filter_size.clone(),
        threads: config.threads.max(1),
    };
    let module = WebFuzzModule::new(config, fuzz);
    run_module(global, "web.fuzz", &args.target, Box::new(module))
}

pub fn run_scan(global: &GlobalOpts, args: &WebScanArgs) -> Result<()> {
    let words = load_wordlist(args.wordlist.as_deref(), DEFAULT_PATHS)?;
    let scan = ScanConfig {
        crawl: CrawlConfig {
            max_pages: args.max_pages,
            max_depth: args.max_depth,
        },
        discover_words: words,
        discover_enabled: !args.no_discover,
    };
    let module = WebScanModule::new(args.web.to_config(), scan);
    run_module(global, "web.scan", &args.target, Box::new(module))
}
