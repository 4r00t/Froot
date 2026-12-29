use std::path::PathBuf;

use anyhow::{anyhow, Result};
use froot_core::{render_report, Engine, OutputFormat};
use froot_net::{NetScanModule, NmapOptions};

use crate::commands::NetScanArgs;
use crate::opts::GlobalOpts;
use crate::{block_on, emit};

pub fn run_netscan(global: &mut GlobalOpts, args: &mut NetScanArgs) -> Result<()> {
    apply_trailing_froot_options(global, args)?;
    let options = NmapOptions {
        target: args.target.clone(),
        extra_args: args.nmap_args.clone(),
        timeout_secs: args.timeout,
        nmap_path: args.nmap_path.clone(),
    };
    let mut engine = Engine::new(global.engine_config())?;
    engine.register(Box::new(
        NetScanModule::new(options).with_follow(args.follow),
    ));
    let report = block_on(engine.run("netscan", &args.target))??;
    let rendered = render_report(&report, global.format)?;
    emit(global, &rendered)
}

/// Because nmap options are passed through verbatim (including leading hyphens),
/// clap captures everything after TARGET. Pull out Froot's own flags if the user
/// wrote them after TARGET, leaving the rest for nmap.
fn apply_trailing_froot_options(global: &mut GlobalOpts, args: &mut NetScanArgs) -> Result<()> {
    let mut remaining = Vec::new();
    let mut iter = std::mem::take(&mut args.nmap_args).into_iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_string(), Some(value.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let mut take_value = |flag: &str| -> Result<String> {
            match &inline {
                Some(value) => Ok(value.clone()),
                None => iter
                    .next()
                    .ok_or_else(|| anyhow!("{flag} requires a value")),
            }
        };
        match name.as_str() {
            "--follow" => args.follow = true,
            "--dry-run" => global.dry_run = true,
            "--yes" => global.yes = true,
            "--no-audit" => global.no_audit = true,
            "--no-graph" => global.no_graph = true,
            "--verbose" => global.verbose = true,
            "--no-color" => global.no_color = true,
            "--timeout" => {
                let value = take_value("--timeout")?;
                args.timeout = value
                    .parse()
                    .map_err(|_| anyhow!("invalid --timeout value '{value}'"))?;
            }
            "--nmap-path" => {
                args.nmap_path = Some(PathBuf::from(take_value("--nmap-path")?));
            }
            "--format" => {
                let value = take_value("--format")?;
                global.format = value.parse::<OutputFormat>().map_err(|e| anyhow!(e))?;
            }
            "--output" => {
                global.output = Some(PathBuf::from(take_value("--output")?));
            }
            "--state-dir" => {
                global.state_dir = PathBuf::from(take_value("--state-dir")?);
            }
            _ => remaining.push(arg),
        }
    }
    args.nmap_args = remaining;
    Ok(())
}
