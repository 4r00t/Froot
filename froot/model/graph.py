"""Common data model (DESIGN.md §2.2 "The graph").

AD as a typed property graph: Nodes (Domain/Host/User/Group/GPO/OU/
CertTemplate/CA/Trust) and Edges (MemberOf/AdminTo/GenericAll/WriteDacl/
Enroll/DCSync/...). Every enumeration module writes into this graph via
idempotent upserts keyed by object identity (DESIGN.md §7 "graph accuracy
at scale"); path-finding (`froot acl ... --path`) is a query over it.

Backing store: SQLite for durability (the design calls for pluggable
storage — this module is the storage-abstraction seam: swap `GraphStore`'s
internals for a real graph DB later without touching module code) plus an
in-memory adjacency view for path queries.
"""
from __future__ import annotations

import json
import sqlite3
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional


class NodeKind:
    DOMAIN = "Domain"
    COMPUTER = "Computer"
    USER = "User"
    GROUP = "Group"
    GPO = "GPO"
    OU = "OU"
    CONTAINER = "Container"
    CERT_TEMPLATE = "CertTemplate"
    CA = "CA"
    TRUST = "Trust"


@dataclass
class Node:
    id: str          # stable key: object SID/GUID, or "domain:name" for synthetic nodes
    kind: str
    name: str
    properties: dict = field(default_factory=dict)


@dataclass
class Edge:
    source: str
    target: str
    kind: str         # e.g. "MemberOf", "GenericAll", "AdminTo", "Enroll", "DCSync"
    properties: dict = field(default_factory=dict)
    source_module: str = ""
    collected_at: float = field(default_factory=time.time)


# Edge kinds considered "interesting" for ACL abuse surfacing (DESIGN.md §5.6
# `--rights interesting`).
INTERESTING_RIGHTS = {
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "ForceChangePassword",
    "AllExtendedRights",
    "AddMember",
    "AddSelf",
    "AddAllowedToAct",
    "AddKeyCredentialLink",
    "WriteSPN",
    "WriteAccountRestrictions",
    "AllowedToDelegate",
    "GetChanges",
    "GetChangesAll",
    "GetChangesInFilteredSet",
    "DCSync",
}


class GraphStore:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._conn = sqlite3.connect(str(db_path))
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS nodes ("
            " id TEXT PRIMARY KEY, kind TEXT, name TEXT, properties TEXT)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS edges ("
            " source TEXT, target TEXT, kind TEXT, properties TEXT,"
            " source_module TEXT, collected_at REAL,"
            " PRIMARY KEY (source, target, kind))"
        )
        self._conn.commit()

    # -- upserts (idempotent — DESIGN.md §7 "graph accuracy") -------------
    def upsert_node(self, node: Node) -> None:
        self._conn.execute(
            "INSERT INTO nodes (id, kind, name, properties) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, name=excluded.name,"
            " properties=json_patch(properties, excluded.properties)",
            # default=str: LDAP values ldap3 formats into non-JSON-native
            # types (datetime for GeneralizedTime attributes like
            # whenCreated/rootDSE's currentTime, bytes for any unrecognized
            # binary attribute) must not crash the whole module run — verified
            # this raises TypeError without the fallback.
            (node.id, node.kind, node.name, json.dumps(node.properties, default=str)),
        )
        self._conn.commit()

    def upsert_edge(self, edge: Edge) -> None:
        self._conn.execute(
            "INSERT INTO edges (source, target, kind, properties, source_module, collected_at)"
            " VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(source, target, kind) DO UPDATE SET"
            " properties=excluded.properties, source_module=excluded.source_module,"
            " collected_at=excluded.collected_at",
            (
                edge.source,
                edge.target,
                edge.kind,
                json.dumps(edge.properties, default=str),
                edge.source_module,
                edge.collected_at,
            ),
        )
        self._conn.commit()

    def bulk_upsert(self, nodes: Iterable[Node] = (), edges: Iterable[Edge] = ()) -> None:
        for n in nodes:
            self.upsert_node(n)
        for e in edges:
            self.upsert_edge(e)

    # -- queries ------------------------------------------------------------
    def get_node(self, node_id: str) -> Optional[Node]:
        row = self._conn.execute(
            "SELECT id, kind, name, properties FROM nodes WHERE id = ?", (node_id,)
        ).fetchone()
        if not row:
            return None
        return Node(id=row[0], kind=row[1], name=row[2], properties=json.loads(row[3] or "{}"))

    def find_node_by_name(self, name: str) -> Optional[Node]:
        row = self._conn.execute(
            "SELECT id, kind, name, properties FROM nodes WHERE name = ? COLLATE NOCASE",
            (name,),
        ).fetchone()
        if not row:
            return None
        return Node(id=row[0], kind=row[1], name=row[2], properties=json.loads(row[3] or "{}"))

    def edges_from(self, node_id: str, rights: Optional[set[str]] = None) -> list[Edge]:
        rows = self._conn.execute(
            "SELECT source, target, kind, properties, source_module, collected_at"
            " FROM edges WHERE source = ?",
            (node_id,),
        ).fetchall()
        edges = [
            Edge(
                source=r[0], target=r[1], kind=r[2],
                properties=json.loads(r[3] or "{}"), source_module=r[4], collected_at=r[5],
            )
            for r in rows
        ]
        if rights:
            edges = [e for e in edges if e.kind in rights]
        return edges

    def edges_to(self, node_id: str, rights: Optional[set[str]] = None) -> list[Edge]:
        rows = self._conn.execute(
            "SELECT source, target, kind, properties, source_module, collected_at"
            " FROM edges WHERE target = ?",
            (node_id,),
        ).fetchall()
        edges = [
            Edge(
                source=r[0], target=r[1], kind=r[2],
                properties=json.loads(r[3] or "{}"), source_module=r[4], collected_at=r[5],
            )
            for r in rows
        ]
        if rights:
            edges = [e for e in edges if e.kind in rights]
        return edges

    def shortest_path(self, source_id: str, target_id: str) -> Optional[list[Edge]]:
        """BFS shortest path by edge count (DESIGN.md §5.6 `--path`,
        §4 BloodHound parity). Swappable for a real graph-DB traversal later."""
        if source_id == target_id:
            return []
        visited = {source_id}
        queue: deque[tuple[str, list[Edge]]] = deque([(source_id, [])])
        while queue:
            node_id, path = queue.popleft()
            for edge in self.edges_from(node_id):
                if edge.target in visited:
                    continue
                new_path = path + [edge]
                if edge.target == target_id:
                    return new_path
                visited.add(edge.target)
                queue.append((edge.target, new_path))
        return None

    def all_nodes(self, kind: Optional[str] = None) -> list[Node]:
        if kind:
            rows = self._conn.execute(
                "SELECT id, kind, name, properties FROM nodes WHERE kind = ?", (kind,)
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT id, kind, name, properties FROM nodes").fetchall()
        return [Node(id=r[0], kind=r[1], name=r[2], properties=json.loads(r[3] or "{}")) for r in rows]

    def node_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]

    def edge_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
