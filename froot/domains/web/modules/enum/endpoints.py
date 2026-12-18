"""web.enum.endpoints — probe a wordlist of paths and graph live endpoints.

Mirrors: ffuf / gobuster / dirb. Read-only enumeration: each probe is a GET
with redirects disabled, so a 3xx response is recorded as a discovered
endpoint (with its Location header) instead of being followed to its
destination.
"""
from __future__ import annotations

from typing import Any, Optional

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.web.model.graph_kinds import WebEdgeKind
from froot.domains.web.model.nodes import endpoint_node, webapp_node
from froot.domains.web.model.wordlist import (
    DEFAULT_ENDPOINT_WORDLIST,
    load_wordlist,
)
from froot.domains.web.proto.http_client import HttpClient, HttpError
from froot.model.graph import Edge


def _normalize_path(path: str) -> str:
    """Return ``path`` with exactly one leading slash."""
    if not path:
        return "/"
    return path if path.startswith("/") else f"/{path}"


def _header_value(headers: Optional[dict], name: str) -> Any:
    """Fetch a header case-insensitively (plain dicts lose requests' casing)."""
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return value
    return None


class EndpointsModule(Module):
    id = "web.enum.endpoints"
    phase = Phase.ENUM
    impact = Impact.READ_ONLY
    attack_ids = ("T1595.002",)
    summary = "Probe a wordlist of paths and record responding endpoints"
    mirrors = "ffuf / gobuster / dirb"
    produces = ("GRAPH_POPULATED",)
    options = (
        (
            ("--wordlist",),
            {
                "default": None,
                "help": "path to a wordlist of endpoint paths (one per line)",
            },
        ),
    )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        base_url = ctx.require_target()
        wordlist = load_wordlist(
            ctx.params.get("wordlist"), DEFAULT_ENDPOINT_WORDLIST
        )

        # Ensure the WebApp exists even if every probe fails, so endpoint
        # nodes from other modules always have a parent to attach to.
        app = webapp_node(base_url)
        ctx.graph.upsert_node(app)

        findings: list[Finding] = []
        nodes: list[Any] = [app]
        edges: list[Edge] = []
        discovered: list[dict] = []

        client = HttpClient(ctx.auth).connect()
        try:
            for entry in wordlist:
                path = _normalize_path(entry)
                try:
                    resp = client.request("GET", path, follow_redirects=False)
                except HttpError:
                    continue
                if resp.status_code == 404:
                    continue

                properties = {
                    "path": path,
                    "status_code": resp.status_code,
                    "url": resp.url,
                    "location": _header_value(resp.headers, "Location"),
                }
                node = endpoint_node(base_url, path, properties)
                ctx.graph.upsert_node(node)
                nodes.append(node)

                edge = Edge(
                    source=app.id,
                    target=node.id,
                    kind=WebEdgeKind.SERVES,
                    source_module=self.id,
                )
                ctx.graph.upsert_edge(edge)
                edges.append(edge)

                discovered.append(dict(properties))
                findings.append(
                    Finding(
                        summary=f"Discovered endpoint {path} ({resp.status_code})",
                        severity="info",
                        data=dict(properties),
                    )
                )
        finally:
            client.close()

        return ModuleResult(
            findings=findings,
            graph_mutations=nodes + edges,
            raw={"wordlist": wordlist, "discovered": discovered},
        )


default_registry.register(EndpointsModule())
