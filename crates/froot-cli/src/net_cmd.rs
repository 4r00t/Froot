use froot_core::{render_report, Engine};
use froot_net::{NetScanModule, NmapOptions};

use crate::commands::NetScanArgs;
use crate::opts::GlobalOpts;
use crate::{block_on, emit};

pub fn run_scan(global: &GlobalOpts, args: NetScanArgs) -> anyhow::Result<()> {
    let options = NmapOptions {
        target: args.target.clone(),
        ports: args.ports,
        service_detection: args.service,
        timeout_secs: args.timeout,
        nmap_path: args.nmap_path,
    };
    let mut engine = Engine::new(global.engine_config())?;
    engine.register(Box::new(NetScanModule::new(options)));
    let report = block_on(engine.run("net.scan", &args.target))??;
    let rendered = render_report(&report, global.format)?;
    emit(global, &rendered)
}
