use roxmltree::Node;

use crate::error::NetError;
use crate::model::{Host, Port, ScanResult, Script, Service};

pub fn parse_nmap_xml(xml: &str) -> Result<ScanResult, NetError> {
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..roxmltree::ParsingOptions::default()
    };
    let doc = roxmltree::Document::parse_with_options(xml, options)
        .map_err(|err| NetError::Parse(err.to_string()))?;
    let root = doc.root_element();
    if root.tag_name().name() != "nmaprun" {
        return Err(NetError::Parse(format!(
            "expected <nmaprun> root element, got <{}>",
            root.tag_name().name()
        )));
    }

    let mut hosts = Vec::new();
    for host_node in element_children(root, "host") {
        let state = child_attr(host_node, "status", "state").unwrap_or("up");
        if state != "up" {
            continue;
        }
        let Some(address) = host_address(host_node) else {
            continue;
        };
        let hostnames = host_hostnames(host_node);
        let ports = match host_node
            .children()
            .find(|node| node.is_element() && node.tag_name().name() == "ports")
        {
            Some(ports_node) => parse_ports(ports_node)?,
            None => Vec::new(),
        };
        let scripts = host_scripts(host_node);
        hosts.push(Host {
            address,
            hostnames,
            ports,
            scripts,
        });
    }

    Ok(ScanResult { hosts })
}

fn element_children<'a, 'input>(
    node: Node<'a, 'input>,
    tag: &'a str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == tag)
}

fn child_attr<'a>(node: Node<'a, '_>, child_tag: &str, attr: &str) -> Option<&'a str> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == child_tag)
        .and_then(|child| child.attribute(attr))
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn host_address(host_node: Node<'_, '_>) -> Option<String> {
    let mut fallback = None;
    for address in element_children(host_node, "address") {
        let Some(addr) = address.attribute("addr") else {
            continue;
        };
        let addr_type = address.attribute("addrtype").unwrap_or("");
        if addr_type == "ipv4" || addr_type == "ipv6" {
            return Some(addr.to_string());
        }
        if fallback.is_none() {
            fallback = Some(addr.to_string());
        }
    }
    fallback
}

fn host_hostnames(host_node: Node<'_, '_>) -> Vec<String> {
    let Some(hostnames_node) = host_node
        .children()
        .find(|node| node.is_element() && node.tag_name().name() == "hostnames")
    else {
        return Vec::new();
    };
    element_children(hostnames_node, "hostname")
        .filter_map(|node| node.attribute("name").map(ToString::to_string))
        .collect()
}

fn parse_ports(ports_node: Node<'_, '_>) -> Result<Vec<Port>, NetError> {
    let mut ports = Vec::new();
    for port_node in element_children(ports_node, "port") {
        let port_id = port_node
            .attribute("portid")
            .ok_or_else(|| NetError::Parse("port missing portid attribute".to_string()))?;
        let port: u16 = port_id
            .parse()
            .map_err(|_| NetError::Parse(format!("invalid portid '{port_id}'")))?;
        let protocol = port_node.attribute("protocol").unwrap_or("tcp").to_string();
        let state = child_attr(port_node, "state", "state")
            .unwrap_or("unknown")
            .to_string();
        let service = port_node
            .children()
            .find(|node| node.is_element() && node.tag_name().name() == "service")
            .map(|service_node| Service {
                name: non_empty(service_node.attribute("name")),
                product: non_empty(service_node.attribute("product")),
                version: non_empty(service_node.attribute("version")),
                extrainfo: non_empty(service_node.attribute("extrainfo")),
            });
        let scripts = element_children(port_node, "script")
            .filter_map(parse_script)
            .collect();
        ports.push(Port {
            protocol,
            port,
            state,
            service,
            scripts,
        });
    }
    Ok(ports)
}

fn host_scripts(host_node: Node<'_, '_>) -> Vec<Script> {
    let mut scripts = Vec::new();
    for hostscript in element_children(host_node, "hostscript") {
        scripts.extend(element_children(hostscript, "script").filter_map(parse_script));
    }
    scripts
}

fn parse_script(node: Node<'_, '_>) -> Option<Script> {
    let id = node.attribute("id")?.to_string();
    let output = node.attribute("output").unwrap_or("").to_string();
    Some(Script { id, output })
}
