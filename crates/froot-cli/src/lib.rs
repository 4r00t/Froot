//! Shared CLI library for the `froot` and `froot-web` binaries.

pub mod commands;
mod core_cmd;
mod net_cmd;
pub mod opts;
mod web_cmd;

use std::future::Future;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches};
use froot_core::CoreError;

pub use commands::{
    Cli, Commands, CoreCommand, NetScanArgs, WebCommand, WebCrawlArgs, WebDiscoverArgs,
    WebFuzzArgs, WebParamsArgs, WebScanArgs, WebUrlArgs,
};
pub use opts::{GlobalOpts, WebOpts};

pub fn run(bin_name: &'static str) -> ExitCode {
    let command = Cli::command().name(bin_name).bin_name(bin_name);
    let matches = command.get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return ExitCode::from(code as u8);
        }
    };

    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            let code = match err.downcast_ref::<CoreError>() {
                Some(CoreError::ConfirmationRequired { .. }) => 3,
                _ => 1,
            };
            ExitCode::from(code)
        }
    }
}

pub fn execute(cli: Cli) -> Result<()> {
    let Cli {
        mut global,
        command,
    } = cli;
    match command {
        Commands::Core { command } => match command {
            CoreCommand::Doctor => core_cmd::run_doctor(&global),
            CoreCommand::Demo => core_cmd::run_demo(&global),
        },
        Commands::Netscan(mut args) => net_cmd::run_netscan(&mut global, &mut args),
        Commands::Web { command } => match command {
            WebCommand::Fingerprint(args) => web_cmd::run_fingerprint(&global, &args),
            WebCommand::Headers(args) => web_cmd::run_headers(&global, &args),
            WebCommand::Tls(args) => web_cmd::run_tls(&global, &args),
            WebCommand::Crawl(args) => web_cmd::run_crawl(&global, &args),
            WebCommand::Discover(args) => web_cmd::run_discover(&global, &args),
            WebCommand::Params(args) => web_cmd::run_params(&global, &args),
            WebCommand::Fuzz(args) => web_cmd::run_fuzz(&global, &args),
            WebCommand::Scan(args) => web_cmd::run_scan(&global, &args),
        },
    }
}

pub(crate) fn block_on<F: Future>(future: F) -> Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;
    Ok(runtime.block_on(future))
}

pub fn emit(global: &GlobalOpts, rendered: &str) -> Result<()> {
    if let Some(path) = &global.output {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, format!("{rendered}\n"))?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}
