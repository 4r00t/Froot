"""Tests for web.recon.fingerprint (Task 3)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.nodes import webapp_id
from froot.domains.web.modules.recon.fingerprint import (
    STATIC_ASSET_PROBES,
    FingerprintModule,
    cookie_flag_findings,
    identify_technologies,
)
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpResponse
from froot.model.graph import GraphStore, Node, Edge


def _ctx(graph: GraphStore, base_url: str = "https://target.local") -> ModuleContext:
    auth = WebAuthContext(base_url=base_url, anonymous=True)
    return ModuleContext(
        targets=[base_url],
        params={},
        auth=auth,
        store=None,
        graph=graph,
        audit=None,
        scope=None,
        engagement_id="E",
        operator="tester",
    )


def _resp(status_code: int = 200, headers: dict | None = None, url: str = "https://target.local/") -> HttpResponse:
    return HttpResponse(status_code=status_code, headers=headers or {}, text="", url=url)


def test_module_metadata():
    module = FingerprintModule()
    assert module.id == "web.recon.fingerprint"
    assert module.phase is Phase.RECON
    assert module.impact is Impact.READ_ONLY
    assert module.attack_ids == ("T1595.002",)


def test_static_asset_probes_exact():
    assert STATIC_ASSET_PROBES == {
        "/wp-login.php": "WordPress",
        "/administrator/manifests/files/joomla.xml": "Joomla",
        "/sites/default/files/": "Drupal",
    }


def test_identify_technologies_server_and_powered_by():
    techs = identify_technologies({"Server": "nginx/1.25", "X-Powered-By": "PHP/8.2"})
    assert techs == [
        {"name": "nginx", "version": "1.25", "evidence": "Server: nginx/1.25"},
        {"name": "PHP", "version": "8.2", "evidence": "X-Powered-By: PHP/8.2"},
    ]


def test_identify_technologies_cookie_names():
    for cookie, expected in [
        ("PHPSESSID=abc; Path=/", "PHP"),
        ("JSESSIONID=def; Path=/", "Java"),
        ("ASP.NET_SessionId=ghi; Path=/", "ASP.NET"),
    ]:
        techs = identify_technologies({"Set-Cookie": cookie})
        assert any(t["name"] == expected for t in techs), techs
        assert all(set(t) == {"name", "version", "evidence"} for t in techs)


def test_identify_technologies_case_insensitive_and_empty():
    assert identify_technologies({}) == []
    techs = identify_technologies({"server": "nginx/1.25", "x-powered-by": "PHP/8.2"})
    assert [(t["name"], t["version"]) for t in techs] == [("nginx", "1.25"), ("PHP", "8.2")]


def test_cookie_flag_findings_missing_flags_low_severity():
    findings = cookie_flag_findings({"Set-Cookie": "PHPSESSID=abc; Path=/"})
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "low"
    missing = finding.data.get("missing", [])
    assert set(missing) == {"Secure", "HttpOnly", "SameSite"}
    assert "PHPSESSID" in finding.summary


def test_cookie_flag_findings_secure_cookie_no_finding():
    findings = cookie_flag_findings(
        {"Set-Cookie": "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}
    )
    assert findings == []


def test_cookie_flag_findings_per_cookie_and_partial_missing():
    header = "a=1; Secure; HttpOnly; SameSite=Lax, b=2; Path=/; Secure"
    findings = cookie_flag_findings({"Set-Cookie": header})
    assert len(findings) == 1
    assert findings[0].data.get("cookie") == "b"
    assert set(findings[0].data.get("missing", [])) == {"HttpOnly", "SameSite"}


def test_cookie_flag_findings_handles_list_header():
    findings = cookie_flag_findings(
        {"Set-Cookie": ["a=1; Secure; HttpOnly; SameSite=Lax", "b=2; Path=/"]}
    )
    assert len(findings) == 1
    assert findings[0].data.get("cookie") == "b"


def test_run_fingerprints_and_populates_graph():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)
    root_headers = {
        "Server": "nginx/1.25",
        "X-Powered-By": "PHP/8.2",
        "Set-Cookie": "PHPSESSID=abc; Path=/",
    }
    responses = {
        "/": _resp(200, root_headers),
        "/wp-login.php": _resp(200, {"Content-Type": "text/html"}),
        "/administrator/manifests/files/joomla.xml": _resp(404),
        "/sites/default/files/": _resp(302),
    }

    with patch("froot.domains.web.modules.recon.fingerprint.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = lambda method, path, **kwargs: responses[path]
        result = FingerprintModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.close.assert_called_once()

        client.request.assert_any_call("GET", "/", follow_redirects=True)
        for path in STATIC_ASSET_PROBES:
            client.request.assert_any_call("GET", path, follow_redirects=False)

    # WebApp node
    app = graph.get_node(webapp_id("https://target.local"))
    assert app is not None
    assert app.kind == WebNodeKind.WEB_APP

    # Technologies: nginx, PHP (deduped from header + cookie), WordPress (static).
    tech_nodes = graph.all_nodes(kind=WebNodeKind.TECHNOLOGY)
    names = {n.name for n in tech_nodes}
    assert {"nginx", "PHP", "WordPress"} <= names
    assert "Joomla" not in names
    assert "Drupal" in names  # 3xx counts as a hit
    tech_by_name = {n.name: n for n in tech_nodes}
    assert tech_by_name["nginx"].properties.get("version") == "1.25"
    assert tech_by_name["PHP"].properties.get("version") == "8.2"

    # One UsesTech edge per unique technology
    edges = graph.edges_from(app.id)
    uses = [e for e in edges if e.kind == WebEdgeKind.USES_TECH]
    assert len(uses) == len({e.target for e in uses})
    assert {e.target for e in uses} == {n.id for n in tech_nodes}
    assert all(e.source_module == "web.recon.fingerprint" for e in uses)

    # Findings: application + technology + cookie
    assert any(f.severity == "low" and "PHPSESSID" in f.summary for f in result.findings)
    assert any("nginx" in f.summary for f in result.findings)
    assert any("WordPress" in f.summary for f in result.findings)
    assert any("https://target.local" in f.summary for f in result.findings)

    # graph_mutations includes upserted nodes and edges
    mut_node_ids = {m.id for m in result.graph_mutations if isinstance(m, Node)}
    mut_edges = {
        (m.source, m.target, m.kind)
        for m in result.graph_mutations
        if isinstance(m, Edge)
    }
    assert app.id in mut_node_ids
    assert {n.id for n in tech_nodes} <= mut_node_ids
    assert mut_edges == {(app.id, n.id, WebEdgeKind.USES_TECH) for n in tech_nodes}
