use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanResult {
    pub hosts: Vec<Host>,
}

impl ScanResult {
    pub fn open_port_count(&self) -> usize {
        self.hosts
            .iter()
            .flat_map(|host| host.ports.iter())
            .filter(|port| port.is_open())
            .count()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub address: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub scripts: Vec<Script>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Port {
    pub protocol: String,
    pub port: u16,
    pub state: String,
    #[serde(default)]
    pub service: Option<Service>,
    #[serde(default)]
    pub scripts: Vec<Script>,
}

/// One NSE script result emitted by nmap (`-sC` / `--script`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Script {
    pub id: String,
    #[serde(default)]
    pub output: String,
}

impl Port {
    pub fn is_open(&self) -> bool {
        self.state.eq_ignore_ascii_case("open")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub extrainfo: Option<String>,
}

impl Service {
    pub fn label(&self) -> String {
        let mut parts = Vec::new();
        for value in [&self.name, &self.product, &self.version]
            .into_iter()
            .flatten()
        {
            if !value.is_empty() {
                parts.push(value.as_str());
            }
        }
        if parts.is_empty() {
            "unknown".to_string()
        } else {
            parts.join(" ")
        }
    }

    /// Product/version/extrainfo without repeating the service name.
    pub fn detail(&self) -> String {
        let mut parts = Vec::new();
        for value in [&self.product, &self.version, &self.extrainfo]
            .into_iter()
            .flatten()
        {
            let value = value.trim();
            if !value.is_empty() {
                parts.push(value);
            }
        }
        parts.join(" ")
    }
}
