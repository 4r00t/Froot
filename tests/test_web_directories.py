"""Tests for web.enum.directories (Task 6)."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.nodes import endpoint_id, webapp_id
from froot.domains.web.modules.enum.directories import (
    DEFAULT_DIRECTORY_WORDLIST,
    DirectoriesModule,
    is_directory_listing,
)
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
    text: str = "",
    url: str = "https://target.local/",
) -> HttpResponse:
    return HttpResponse(
        status_code=status_code, headers=headers or {}, text=text, url=url
    )


def test_default_directory_wordlist_exact():
    assert DEFAULT_DIRECTORY_WORDLIST == (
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


def test_module_metadata():
    module = DirectoriesModule()
    assert module.id == "web.enum.directories"
    assert module.phase is Phase.ENUM
    assert module.impact is Impact.READ_ONLY


def test_module_wordlist_option_defaults_to_none():
    flags = {name for names, _kwargs in DirectoriesModule.options for name in names}
    assert "--wordlist" in flags
    kwargs = next(
        kwargs
        for names, kwargs in DirectoriesModule.options
        if "--wordlist" in names
    )
    assert kwargs.get("default") is None


@pytest.mark.parametrize(
    "text",
    [
        "<title>Index of /admin</title>",
        "<H1>INDEX OF /backup</H1>",
        "<h1>Index of /</h1>",
        "Directory listing for /files/",
        "DIRECTORY LISTING FOR /logs/",
        '<a href="../">Parent Directory</a>',
        "<a href='/'>parent directory</a>",
        "[To Parent Directory]",
        "[TO PARENT DIRECTORY]",
    ],
)
def test_is_directory_listing_detects_known_markers(text: str):
    assert is_directory_listing(_resp(text=text)) is True


@pytest.mark.parametrize(
    "text",
    [
        "",
        "<title>Welcome</title><p>Nothing to see here.</p>",
        "<a href='/index'>Index</a>",
        "directory",
    ],
)
def test_is_directory_listing_ignores_ordinary_pages(text: str):
    assert is_directory_listing(_resp(text=text)) is False


def test_run_records_directories_and_skips_404_and_http_errors(tmp_path: Path):
    wordlist = tmp_path / "dirs.txt"
    wordlist.write_text(
        "admin\n/backup/\nredirect\nmissing\nboom\n", encoding="utf-8"
    )

    graph = GraphStore(":memory:")
    ctx = _ctx(graph, params={"wordlist": str(wordlist)})
    responses = {
        "/admin/": _resp(200, url="https://target.local/admin/"),
        "/backup/": _resp(
            200,
            text="<title>Index of /backup</title>",
            url="https://target.local/backup/",
        ),
        "/redirect/": _resp(
            301,
            {"Location": "/redirected/"},
            url="https://target.local/redirect/",
        ),
        "/missing/": _resp(404, url="https://target.local/missing/"),
    }

    def fake_request(method, path, **kwargs):
        if path == "/boom/":
            raise HttpError(f"GET {path} failed")
        return responses[path]

    with patch(
        "froot.domains.web.modules.enum.directories.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DirectoriesModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.close.assert_called_once()

        probed = [call.args[1] for call in client.request.call_args_list]
        assert probed == [
            "/admin/",
            "/backup/",
            "/redirect/",
            "/missing/",
            "/boom/",
        ]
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
    assert set(by_path) == {"/admin/", "/backup/", "/redirect/"}

    admin = by_path["/admin/"]
    assert admin.id == endpoint_id("https://target.local", "/admin/")
    assert admin.name == "/admin/"
    assert admin.properties["directory"] is True
    assert admin.properties["status_code"] == 200
    assert admin.properties["url"] == "https://target.local/admin/"
    assert admin.properties["location"] is None
    assert admin.properties["open_listing"] is False

    backup = by_path["/backup/"]
    assert backup.properties["directory"] is True
    assert backup.properties["open_listing"] is True

    redirect = by_path["/redirect/"]
    assert redirect.properties["status_code"] == 301
    assert redirect.properties["location"] == "/redirected/"

    serves = [
        edge
        for edge in graph.edges_from(app_id)
        if edge.kind == WebEdgeKind.SERVES
    ]
    assert {edge.target for edge in serves} == {
        admin.id,
        backup.id,
        redirect.id,
    }
    assert all(edge.source == app_id for edge in serves)
    assert all(edge.source_module == "web.enum.directories" for edge in serves)

    high = [f for f in result.findings if f.severity == "high"]
    assert len(high) == 1
    assert high[0].summary == "open directory listing: /backup/"
    assert high[0].data["path"] == "/backup/"

    info = [f for f in result.findings if f.severity == "info"]
    assert {f.data["path"] for f in info} == {"/admin/", "/redirect/"}
    assert all(f.summary.startswith("Discovered directory ") for f in info)

    mutated_nodes = {m.id for m in result.graph_mutations if isinstance(m, Node)}
    mutated_edges = {
        (m.source, m.target, m.kind)
        for m in result.graph_mutations
        if isinstance(m, Edge)
    }
    assert mutated_nodes == {app_id, admin.id, backup.id, redirect.id}
    assert mutated_edges == {
        (app_id, admin.id, WebEdgeKind.SERVES),
        (app_id, backup.id, WebEdgeKind.SERVES),
        (app_id, redirect.id, WebEdgeKind.SERVES),
    }


def test_run_uses_default_wordlist_and_forces_trailing_slash():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)
    requested: list[str] = []

    def fake_request(method, path, **kwargs):
        requested.append(path)
        return _resp(404, url=f"https://target.local{path}")

    with patch(
        "froot.domains.web.modules.enum.directories.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DirectoriesModule().run(ctx)

    assert requested == [
        "/admin/",
        "/backup/",
        "/uploads/",
        "/assets/",
        "/static/",
        "/files/",
        "/logs/",
        "/.git/",
        "/.svn/",
    ]
    assert graph.get_node(webapp_id("https://target.local")) is not None
    assert graph.all_nodes(kind=WebNodeKind.ENDPOINT) == []
    assert result.findings == []
    client.close.assert_called_once()


def test_run_ensures_webapp_node_even_when_every_probe_errors():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph, params={"wordlist": None})

    with patch(
        "froot.domains.web.modules.enum.directories.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = HttpError("connection refused")
        result = DirectoriesModule().run(ctx)

    assert graph.get_node(webapp_id("https://target.local")) is not None
    assert graph.all_nodes(kind=WebNodeKind.ENDPOINT) == []
    assert result.findings == []
    client.close.assert_called_once()
