"""Tests for web graph vocabulary constants and node/id helpers."""
from __future__ import annotations

from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.nodes import (
    endpoint_id,
    endpoint_node,
    normalize_base_url,
    technology_node,
    webapp_id,
    webapp_node,
)
from froot.model.graph import Node, NodeKind


def test_node_kind_constants():
    assert WebNodeKind.WEB_APP == "WebApp"
    assert WebNodeKind.ENDPOINT == "Endpoint"
    assert WebNodeKind.PARAMETER == "Parameter"
    assert WebNodeKind.TECHNOLOGY == "Technology"
    assert WebNodeKind.VULNERABILITY == "Vulnerability"


def test_edge_kind_constants():
    assert WebEdgeKind.SERVES == "Serves"
    assert WebEdgeKind.EXPOSES == "Exposes"
    assert WebEdgeKind.USES_TECH == "UsesTech"
    assert WebEdgeKind.VULNERABLE_TO == "VulnerableTo"


def test_edge_kind_docstring_documents_direction():
    doc = WebEdgeKind.__doc__ or ""
    assert "WebApp->Endpoint" in doc
    assert "Endpoint->Parameter" in doc
    assert "WebApp->Technology" in doc
    assert "WebApp/Endpoint->Vulnerability" in doc


def test_normalize_base_url_strips_trailing_slash_except_root():
    assert normalize_base_url("https://target.local/") == "https://target.local"
    assert normalize_base_url("https://target.local") == "https://target.local"
    assert normalize_base_url("https://target.local/app/") == "https://target.local/app"
    assert normalize_base_url("/") == "/"


def test_webapp_id_consistent_across_trailing_slash():
    assert webapp_id("https://target.local") == webapp_id("https://target.local/")
    assert webapp_id("https://target.local/") == "webapp:https://target.local"


def test_endpoint_id_normalizes_leading_slash_and_base_url():
    base_a = endpoint_id("https://target.local", "admin/login")
    base_b = endpoint_id("https://target.local/", "/admin/login")
    assert base_a == base_b
    assert base_a == "webapp:https://target.local:endpoint:/admin/login"


def test_webapp_node_kind_name_id_and_properties():
    node = webapp_node("https://target.local/", {"title": "Lab"})
    assert isinstance(node, Node)
    assert node.id == "webapp:https://target.local"
    assert node.kind == WebNodeKind.WEB_APP
    assert node.name == "https://target.local"
    assert node.properties == {"title": "Lab"}

    bare = webapp_node("https://target.local")
    assert bare.properties == {}


def test_endpoint_node_kind_name_id_and_path():
    node = endpoint_node("https://target.local/", "login", {"status_code": 200})
    assert node.id == "webapp:https://target.local:endpoint:/login"
    assert node.kind == WebNodeKind.ENDPOINT
    assert node.name == "/login"
    assert node.properties["path"] == "/login"
    assert node.properties["status_code"] == 200

    slug = endpoint_node("https://target.local", "/api/users")
    assert slug.id == "webapp:https://target.local:endpoint:/api/users"
    assert slug.name == "/api/users"
    assert slug.properties["path"] == "/api/users"


def test_technology_node_slug_id_and_kind():
    node = technology_node("Apache HTTP Server", {"version": "2.4"})
    assert isinstance(node, Node)
    assert node.id == "tech:apache-http-server"
    assert node.kind == WebNodeKind.TECHNOLOGY
    assert node.name == "Apache HTTP Server"
    assert node.properties == {"version": "2.4"}

    assert technology_node("WordPress").id == "tech:wordpress"
    assert technology_node("ASP.NET").id == "tech:asp-net"


def test_web_nodes_use_web_vocabulary_not_ad_node_kind():
    # Guard against accidentally reusing AD's NodeKind constants.
    assert WebNodeKind.WEB_APP != NodeKind.DOMAIN
