use std::fs;

use froot_core::{
    AuditBus, AuditRecord, CredKind, Credential, CredentialStore, Edge, GraphStore, Impact, Node,
};
use serde_json::json;
use tempfile::tempdir;

fn record(module_id: &str) -> AuditRecord {
    AuditRecord {
        timestamp_ms: 123,
        module_id: module_id.to_string(),
        target: "https://app.lab.local".to_string(),
        impact: Impact::ReadOnly,
        dry_run: false,
        status: "ok".to_string(),
        summary: "done".to_string(),
        findings: 1,
    }
}

#[test]
fn audit_appends_jsonl_records() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let bus = AuditBus::new(Some(path.clone()));

    bus.write(&record("demo")).unwrap();
    bus.write(&record("demo")).unwrap();

    let text = fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["module_id"], "demo");
    assert_eq!(parsed["impact"], "READ_ONLY");
    assert_eq!(parsed["findings"], 1);
}

#[test]
fn disabled_audit_writes_nothing() {
    let dir = tempdir().unwrap();
    let bus = AuditBus::new(None);
    bus.write(&record("demo")).unwrap();
    assert!(!dir.path().join("audit.jsonl").exists());
}

#[test]
fn graph_upserts_nodes_and_edges() {
    let graph = GraphStore::open_in_memory().unwrap();
    let host = Node {
        id: "host:10.0.0.5".into(),
        kind: "host".into(),
        label: "10.0.0.5".into(),
        properties: json!({"address": "10.0.0.5"}),
    };
    let port = Node {
        id: "port:10.0.0.5:80/tcp".into(),
        kind: "port".into(),
        label: "80/tcp".into(),
        properties: json!({"port": 80}),
    };
    graph.upsert_node(&host).unwrap();
    graph.upsert_node(&port).unwrap();
    graph.upsert_node(&port).unwrap(); // idempotent upsert

    let edge = Edge {
        from: host.id.clone(),
        to: port.id.clone(),
        kind: "has_port".into(),
        properties: json!({}),
    };
    graph.upsert_edge(&edge).unwrap();
    graph.upsert_edge(&edge).unwrap();

    assert_eq!(graph.counts().unwrap(), (2, 1));
    assert_eq!(graph.nodes().unwrap().len(), 2);
    assert_eq!(graph.edges().unwrap().len(), 1);
    assert_eq!(
        graph.node("host:10.0.0.5").unwrap().unwrap().label,
        "10.0.0.5"
    );
    assert!(graph.node("missing").unwrap().is_none());
}

#[test]
fn graph_upsert_updates_existing_node_properties() {
    let graph = GraphStore::open_in_memory().unwrap();
    let mut node = Node {
        id: "host:10.0.0.5".into(),
        kind: "host".into(),
        label: "old".into(),
        properties: json!({"v": 1}),
    };
    graph.upsert_node(&node).unwrap();
    node.label = "new".into();
    node.properties = json!({"v": 2});
    graph.upsert_node(&node).unwrap();

    let stored = graph.node("host:10.0.0.5").unwrap().unwrap();
    assert_eq!(stored.label, "new");
    assert_eq!(stored.properties["v"], 2);
    assert_eq!(graph.counts().unwrap().0, 1);
}

#[test]
fn graph_persists_to_sqlite_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("graph.db");
    {
        let graph = GraphStore::open(&path).unwrap();
        graph
            .upsert_node(&Node {
                id: "host:1.1.1.1".into(),
                kind: "host".into(),
                label: "1.1.1.1".into(),
                properties: json!({}),
            })
            .unwrap();
    }
    let graph = GraphStore::open(&path).unwrap();
    assert_eq!(graph.counts().unwrap(), (1, 0));
}

#[test]
fn credentials_redact_secret_in_debug_output() {
    let mut store = CredentialStore::new();
    store.add(Credential {
        kind: CredKind::Password,
        username: Some("alice".into()),
        secret: "s3cret-value".into(),
        target: Some("app.lab.local".into()),
    });

    assert_eq!(store.len(), 1);
    assert_eq!(store.entries()[0].secret, "s3cret-value");
    let debug = format!("{store:?}");
    assert!(!debug.contains("s3cret-value"));
    assert!(debug.contains("***"));
    assert!(debug.contains("alice"));
}
