"""web.enum.directories — probe directory wordlist and flag open listings.

Mirrors: gobuster dir / dirb / feroxbuster. Read-only enumeration: each
probe is a GET with redirects disabled, so a 3xx response is recorded as a
discovered directory (with its Location header) instead of being followed.
Responses whose body exposes a classic directory index are reported as
high-severity findings.
"""
from __future__ import annotations

from typing import Any, Optional

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.web.model.graph_kinds import WebEdgeKind
from froot.domains.web.model.nodes import endpoint_node, webapp_node
from froot.domains.web.model.wordlist import load_wordlist
from froot.domains.web.proto.http_client import HttpClient, HttpError
from froot.model.graph import Edge

DEFAULT_DIRECTORY_WORDLIST = (
    "admin/",
    "backup/",
    "uploads/",
    "assets/",
    "static/",
    "files/",
    "logs/",
    ".git/",
    ".svn/",
)

# Markers emitted by common directory-index servers (Apache, nginx, IIS,
# Python's http.server, ...). Matched case-insensitively against the body.
LISTING_MARKERS = (
    "<title>index of /",
    "<h1>index of /",
    "directory listing for",
    "parent directory</a>",
    "[to parent directory]",
)


def _normalize_directory_path(path: str) -> str:
    """Return ``path`` with one leading and one trailing slash."""
    if not path:
        return "/"
    normalized = path if path.startswith("/") else f"/{path}"
    return normalized if normalized.endswith("/") else f"{normalized}/"


def _header_value(headers: Optional[dict], name: str) -> Any:
    """Fetch a header case-insensitively (plain dicts lose requests' casing)."""
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return value
    return None


def is_directory_listing(resp) -> bool:
    """Return True when ``resp.text`` looks like an open directory index."""
    text = (resp.text or "").lower()
    return any(marker in text for marker in LISTING_MARKERS)


class DirectoriesModule(Module):
    id = "web.enum.directories"
    phase = Phase.ENUM
    impact = Impact.READ_ONLY
    attack_ids = ("T1595.003",)
    summary = "Probe a wordlist of directories and flag open directory listings"
    mirrors = "gobuster dir / dirb / feroxbuster"
    produces = ("GRAPH_POPULATED",)
    options = (
        (
            ("--wordlist",),
            {
                "default": None,
                "help": "path to a wordlist of directory paths (one per line)",
            },
        ),
    )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        base_url = ctx.require_target()
        wordlist = load_wordlist(
            ctx.params.get("wordlist"), DEFAULT_DIRECTORY_WORDLIST
        )

        # Ensure the WebApp exists even if every probe fails, so directory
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
                path = _normalize_directory_path(entry)
                try:
                    resp = client.request("GET", path, follow_redirects=False)
                except HttpError:
                    continue
                if resp.status_code == 404:
                    continue

                listing = is_directory_listing(resp)
                properties = {
                    "path": path,
                    "status_code": resp.status_code,
                    "url": resp.url,
                    "location": _header_value(resp.headers, "Location"),
                    "directory": True,
                    "open_listing": listing,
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
                if listing:
                    findings.append(
                        Finding(
                            summary=f"open directory listing: {path}",
                            severity="high",
                            data=dict(properties),
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            summary=f"Discovered directory {path} ({resp.status_code})",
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


default_registry.register(DirectoriesModule())
