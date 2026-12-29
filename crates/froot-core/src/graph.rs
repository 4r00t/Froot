use std::fs;
use std::path::Path;

use rusqlite::types::Type;
use rusqlite::{params, Connection, Row};

use crate::error::CoreError;
use crate::model::{Edge, Node};

/// SQLite-backed shared attack graph.
pub struct GraphStore {
    conn: Connection,
}

impl GraphStore {
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), CoreError> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                label TEXT NOT NULL,
                properties TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS edges (
                from_id TEXT NOT NULL,
                to_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                properties TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (from_id, to_id, kind)
            );",
        )?;
        Ok(())
    }

    pub fn upsert_node(&self, node: &Node) -> Result<(), CoreError> {
        let properties = serde_json::to_string(&node.properties)?;
        self.conn.execute(
            "INSERT INTO nodes (id, kind, label, properties)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               kind = excluded.kind,
               label = excluded.label,
               properties = excluded.properties",
            params![node.id, node.kind, node.label, properties],
        )?;
        Ok(())
    }

    pub fn upsert_edge(&self, edge: &Edge) -> Result<(), CoreError> {
        let properties = serde_json::to_string(&edge.properties)?;
        self.conn.execute(
            "INSERT INTO edges (from_id, to_id, kind, properties)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(from_id, to_id, kind) DO UPDATE SET
               properties = excluded.properties",
            params![edge.from, edge.to, edge.kind, properties],
        )?;
        Ok(())
    }

    pub fn node(&self, id: &str) -> Result<Option<Node>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, kind, label, properties FROM nodes WHERE id = ?1")?;
        let mut rows = stmt.query_map([id], Self::row_to_node)?;
        match rows.next() {
            Some(Ok(node)) => Ok(Some(node)),
            Some(Err(err)) => Err(err.into()),
            None => Ok(None),
        }
    }

    pub fn nodes(&self) -> Result<Vec<Node>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, kind, label, properties FROM nodes ORDER BY id")?;
        let rows = stmt.query_map([], Self::row_to_node)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn edges(&self) -> Result<Vec<Edge>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT from_id, to_id, kind, properties FROM edges ORDER BY from_id, to_id, kind",
        )?;
        let rows = stmt.query_map([], Self::row_to_edge)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn counts(&self) -> Result<(usize, usize), CoreError> {
        let nodes: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |row| row.get(0))?;
        let edges: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM edges", [], |row| row.get(0))?;
        Ok((nodes as usize, edges as usize))
    }

    fn row_to_node(row: &Row<'_>) -> rusqlite::Result<Node> {
        let properties: String = row.get(3)?;
        let properties = serde_json::from_str(&properties).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(err))
        })?;
        Ok(Node {
            id: row.get(0)?,
            kind: row.get(1)?,
            label: row.get(2)?,
            properties,
        })
    }

    fn row_to_edge(row: &Row<'_>) -> rusqlite::Result<Edge> {
        let properties: String = row.get(3)?;
        let properties = serde_json::from_str(&properties).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(err))
        })?;
        Ok(Edge {
            from: row.get(0)?,
            to: row.get(1)?,
            kind: row.get(2)?,
            properties,
        })
    }
}

pub fn default_graph_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("graph.db")
}
