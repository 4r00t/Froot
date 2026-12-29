use std::fmt;

use serde::{Deserialize, Serialize};

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

/// Safety tier of a module. Drives confirmation gating in the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Impact {
    ReadOnly,
    StateChanging,
    Destructive,
}

impl Impact {
    pub fn as_str(self) -> &'static str {
        match self {
            Impact::ReadOnly => "READ_ONLY",
            Impact::StateChanging => "STATE_CHANGING",
            Impact::Destructive => "DESTRUCTIVE",
        }
    }

    pub fn requires_confirmation(self) -> bool {
        !matches!(self, Impact::ReadOnly)
    }
}

impl fmt::Display for Impact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Attack-lifecycle phase; used to group commands and modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Recon,
    Enum,
    Access,
    CredAccess,
    Lateral,
    Privesc,
    Dominance,
    Util,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Phase::Recon => "recon",
            Phase::Enum => "enum",
            Phase::Access => "access",
            Phase::CredAccess => "cred",
            Phase::Lateral => "lateral",
            Phase::Privesc => "privesc",
            Phase::Dominance => "dominance",
            Phase::Util => "util",
        };
        f.write_str(s)
    }
}

/// A node in the shared attack graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default = "empty_object")]
    pub properties: serde_json::Value,
}

/// A directed edge in the shared attack graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default = "empty_object")]
    pub properties: serde_json::Value,
}
