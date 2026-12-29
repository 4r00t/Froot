use anyhow::Result;
use froot_core::{render_report, Engine, Module};
use froot_web::crawl::CrawlConfig;
use froot_web::{WebCrawlModule, WebFingerprintModule, WebHeadersModule, WebTlsModule};

use crate::commands::{WebCrawlArgs, WebUrlArgs};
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
