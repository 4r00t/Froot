"""Tests for web.enum.endpoints and the wordlist helper (Task 5)."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.nodes import endpoint_id, webapp_id
from froot.domains.web.model.wordlist import (
    DEFAULT_ENDPOINT_WORDLIST,
    load_wordlist,
)
from froot.domains.web.modules.enum.endpoints import EndpointsModule
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpError, HttpResponse
from froot.model.graph import Edge, GraphStore, Node


def _ctx(
    graph: GraphStore,
    params: dict | None = None,
    base_url: str = "https://target.local",
) -> ModuleContext:
    auth = WebAuthContext(base_url=base_url, anonymous=True)
    return ModuleContext(
        targets=[base_url],
        params=params or {},
        auth=auth,
        store=None,
        graph=graph,
        audit=None,
        scope=None,
        engagement_id="E",
        operator="tester",
    )


def _resp(
    status_code: int = 200,
    headers: dict | None = None,
    url: str = "https://target.local/",
) -> HttpResponse:
    return HttpResponse(
        status_code=status_code, headers=headers or {}, text="", url=url
    )


def test_default_endpoint_wordlist_exact():
    assert DEFAULT_ENDPOINT_WORDLIST == (
        "admin",
        "login",
        "api",
        "robots.txt",
        ".git/HEAD",
        "health",
        "actuator/health",
    )


def test_module_metadata():
    module = EndpointsModule()
    assert module.id == "web.enum.endpoints"
    assert module.phase is Phase.ENUM
    assert module.impact is Impact.READ_ONLY
    assert module.attack_ids == ("T1595.002",)


def test_module_wordlist_option_defaults_to_none():
    flags = {name for names, _kwargs in EndpointsModule.options for name in names}
    assert "--wordlist" in flags
    kwargs = next(
        kwargs
        for names, kwargs in EndpointsModule.options
        if "--wordlist" in names
    )
    assert kwargs.get("default") is None


def test_load_wordlist_returns_builtin_default_when_path_none():
    loaded = load_wordlist(None, DEFAULT_ENDPOINT_WORDLIST)
    assert loaded == list(DEFAULT_ENDPOINT_WORDLIST)
    # A fresh list, not the caller's tuple or a shared mutable object.
    assert isinstance(loaded, list)
    assert loaded is not DEFAULT_ENDPOINT_WORDLIST


def test_load_wordlist_reads_custom_file_skipping_comments_and_blanks(tmp_path: Path):
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text(
        "admin\n\n# a comment\nlogin\n  /api  \nrobots.txt\n# trailing\n",
        encoding="utf-8",
    )
    assert load_wordlist(str(wordlist), DEFAULT_ENDPOINT_WORDLIST) == [
        "admin",
        "login",
        "/api",
        "robots.txt",
    ]


def test_load_wordlist_missing_file_raises_value_error_with_path(tmp_path: Path):
    missing = tmp_path / "does-not-exist.txt"
    with pytest.raises(ValueError) as excinfo:
        load_wordlist(str(missing), DEFAULT_ENDPOINT_WORDLIST)
    assert str(missing) in str(excinfo.value)


def test_run_records_non_404_and_skips_404_and_http_errors(tmp_path: Path):
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("admin\n/login\nmissing\nboom\n", encoding="utf-8")

    graph = GraphStore(":memory:")
    ctx = _ctx(graph, params={"wordlist": str(wordlist)})
    responses = {
        "/admin": _resp(200, url="https://target.local/admin"),
        "/login": _resp(
            302,
            {"location": "/dashboard"},
            url="https://target.local/login",
        ),
        "/missing": _resp(404, url="https://target.local/missing"),
    }

    def fake_request(method, path, **kwargs):
        if path == "/boom":
            raise HttpError(f"GET {path} failed")
        return responses[path]

    with patch(
        "froot.domains.web.modules.enum.endpoints.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = EndpointsModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.close.assert_called_once()

        probed = [call.args[1] for call in client.request.call_args_list]
        assert probed == ["/admin", "/login", "/missing", "/boom"]
        assert all(
            call.kwargs.get("follow_redirects") is False
            for call in client.request.call_args_list
        )

    app_id = webapp_id("https://target.local")
    app = graph.get_node(app_id)
    assert app is not None
    assert app.kind == WebNodeKind.WEB_APP

    endpoints = graph.all_nodes(kind=WebNodeKind.ENDPOINT)
    by_path = {node.properties["path"]: node for node in endpoints}
    assert set(by_path) == {"/admin", "/login"}

    admin = by_path["/admin"]
    assert admin.id == endpoint_id("https://target.local", "/admin")
    assert admin.name == "/admin"
    assert admin.properties["status_code"] == 200
    assert admin.properties["url"] == "https://target.local/admin"
    assert admin.properties["location"] is None

    login = by_path["/login"]
    assert login.properties["status_code"] == 302
    assert login.properties["url"] == "https://target.local/login"
    # Header lookup is case-insensitive (requests sends "Location").
    assert login.properties["location"] == "/dashboard"

    serves = [
        edge
        for edge in graph.edges_from(app_id)
        if edge.kind == WebEdgeKind.SERVES
    ]
    assert {edge.target for edge in serves} == {admin.id, login.id}
    assert all(edge.source == app_id for edge in serves)
    assert all(edge.source_module == "web.enum.endpoints" for edge in serves)

    info_findings = [f for f in result.findings if f.severity == "info"]
    assert len(info_findings) == 2
    assert {f.data["path"] for f in info_findings} == {"/admin", "/login"}

    mutated_nodes = {m.id for m in result.graph_mutations if isinstance(m, Node)}
    mutated_edges = {
        (m.source, m.target, m.kind)
        for m in result.graph_mutations
        if isinstance(m, Edge)
    }
    assert mutated_nodes == {app_id, admin.id, login.id}
    assert mutated_edges == {
        (app_id, admin.id, WebEdgeKind.SERVES),
        (app_id, login.id, WebEdgeKind.SERVES),
    }


def test_run_uses_default_wordlist_and_normalizes_paths():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)
    requested: list[str] = []

    def fake_request(method, path, **kwargs):
        requested.append(path)
        return _resp(404, url=f"https://target.local{path}")

    with patch(
        "froot.domains.web.modules.enum.endpoints.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = EndpointsModule().run(ctx)

    assert requested == [
        "/admin",
        "/login",
        "/api",
        "/robots.txt",
        "/.git/HEAD",
        "/health",
        "/actuator/health",
    ]
    assert graph.get_node(webapp_id("https://target.local")) is not None
    assert graph.all_nodes(kind=WebNodeKind.ENDPOINT) == []
    assert result.findings == []


def test_run_ensures_webapp_node_even_when_every_probe_errors():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph, params={"wordlist": None})

    with patch(
        "froot.domains.web.modules.enum.endpoints.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = HttpError("connection refused")
        result = EndpointsModule().run(ctx)

    assert graph.get_node(webapp_id("https://target.local")) is not None
    assert graph.all_nodes(kind=WebNodeKind.ENDPOINT) == []
    assert result.findings == []
    client.close.assert_called_once()
