//! Network scanning domain: nmap wrapper, XML parser, and `netscan` module.

pub mod analysis;
pub mod error;
pub mod follow;
pub mod model;
pub mod module;
pub mod parser;
pub mod runner;

pub use error::NetError;
pub use follow::{discover_web_targets, probe_web_target, WebProbe, WebTarget};
pub use model::{Host, Port, ScanResult, Script, Service};
pub use module::NetScanModule;
pub use parser::parse_nmap_xml;
pub use runner::{build_args, command_preview, run_nmap, validate_args, NmapOptions};
