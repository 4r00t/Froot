//! Network scanning domain: nmap wrapper, XML parser, and `net.scan` module.

pub mod error;
pub mod model;
pub mod module;
pub mod parser;
pub mod runner;

pub use error::NetError;
pub use model::{Host, Port, ScanResult, Service};
pub use module::NetScanModule;
pub use parser::parse_nmap_xml;
pub use runner::{build_args, command_preview, run_nmap, NmapOptions};
