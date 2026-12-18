"""Stable ids and Node constructors for web-domain graph objects.

Id conventions:
    WebApp:       webapp:<normalized-base-url>
    Endpoint:     <webapp-id>:endpoint:<leading-slash-path>
    Technology:   tech:<slug>

``normalize_base_url`` strips trailing slashes so calls with
``https://target.local`` and ``https://target.local/`` address the same
WebApp node; a bare root ``/`` is preserved.
"""
from __future__ import annotations

import re
from typing import Optional

from froot.domains.web.model.graph_kinds import WebNodeKind
from froot.model.graph import Node


def normalize_base_url(url: str) -> str:
    """Strip trailing slashes from a base URL, except for bare root '/'."""
    stripped = url.rstrip("/")
    return stripped or "/"


def _leading_slash_path(path: str) -> str:
    if not path:
        return "/"
    return path if path.startswith("/") else f"/{path}"


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug


def webapp_id(base_url: str) -> str:
    """Return the stable graph id for a web application."""
    return f"webapp:{normalize_base_url(base_url)}"


def endpoint_id(base_url: str, path: str) -> str:
    """Return the stable graph id for an endpoint of a web application."""
    return f"{webapp_id(base_url)}:endpoint:{_leading_slash_path(path)}"


def webapp_node(base_url: str, properties: Optional[dict] = None) -> Node:
    """Build a WebApp node for ``base_url``."""
    normalized = normalize_base_url(base_url)
    return Node(
        id=f"webapp:{normalized}",
        kind=WebNodeKind.WEB_APP,
        name=normalized,
        properties=dict(properties) if properties else {},
    )


def endpoint_node(
    base_url: str, path: str, properties: Optional[dict] = None
) -> Node:
    """Build an Endpoint node for ``path`` under ``base_url``."""
    normalized_path = _leading_slash_path(path)
    merged = {"path": normalized_path}
    if properties:
        merged.update(properties)
    return Node(
        id=endpoint_id(base_url, normalized_path),
        kind=WebNodeKind.ENDPOINT,
        name=normalized_path,
        properties=merged,
    )


def technology_node(name: str, properties: Optional[dict] = None) -> Node:
    """Build a Technology node keyed by a slugified technology name."""
    return Node(
        id=f"tech:{_slugify(name)}",
        kind=WebNodeKind.TECHNOLOGY,
        name=name,
        properties=dict(properties) if properties else {},
    )
