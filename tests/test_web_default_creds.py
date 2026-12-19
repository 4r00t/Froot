"""Tests for web.cred.default-creds (Task 8)."""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.nodes import technology_node, webapp_id, webapp_node
from froot.domains.web.modules.cred.default_creds import (
    DEFAULT_CRED_PROFILES,
    DefaultCredProfile,
    DefaultCredsModule,
    matching_profiles,
)
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpError, HttpResponse
from froot.model.graph import Edge, GraphStore
from froot.store.credentials import CredKind, CredentialStore


def _scope(enabled: bool = True, margin: int = 2):
    return SimpleNamespace(
        config=SimpleNamespace(
            lockout_guard_enabled=enabled,
            lockout_threshold_margin=margin,
        )
    )


def _graph_with_techs(
    *tech_names: str, base_url: str = "https://target.local"
) -> GraphStore:
    graph = GraphStore(":memory:")
    app = webapp_node(base_url)
    graph.upsert_node(app)
    for name in tech_names:
        tech = technology_node(name)
        graph.upsert_node(tech)
        graph.upsert_edge(
            Edge(
                source=app.id,
                target=tech.id,
                kind=WebEdgeKind.USES_TECH,
                source_module="web.recon.fingerprint",
            )
        )
    return graph


def _ctx(
    *,
    graph: GraphStore | None = None,
    params: dict | None = None,
    scope=None,
    store=None,
    base_url: str = "https://target.local",
) -> ModuleContext:
    auth = WebAuthContext(base_url=base_url, anonymous=True)
    return ModuleContext(
        targets=[base_url],
        params=params or {},
        auth=auth,
        store=store,
        graph=graph or GraphStore(":memory:"),
        audit=None,
        scope=scope,
        engagement_id="E",
        operator="tester",
    )


def _resp(status_code: int = 200, text: str = "") -> HttpResponse:
    return HttpResponse(
        status_code=status_code,
        headers={},
        text=text,
        url="https://target.local/wp-login.php",
    )


def test_profiles_cover_common_technologies_with_admin_admin():
    techs = {profile.technology: profile for profile in DEFAULT_CRED_PROFILES}
    assert {"WordPress", "Joomla", "Drupal", "Jenkins"} <= set(techs)

    for profile in DEFAULT_CRED_PROFILES:
        assert isinstance(profile, DefaultCredProfile)
        assert ("admin", "admin") in profile.credentials

    wp = techs["WordPress"]
    assert wp.login_path == "/wp-login.php"
    assert wp.username_field == "log"
    assert wp.password_field == "pwd"

    with pytest.raises(FrozenInstanceError):
        wp.login_path = "/other"  # type: ignore[misc]


def test_matching_profiles_case_insensitive_substring_and_dedupes():
    matched = matching_profiles(["wordpress 6.4", "JENKINS", "WordPress"])
    assert [p.technology for p in matched] == ["WordPress", "Jenkins"]

    assert matching_profiles(["nginx", "PHP"]) == []
    assert matching_profiles([]) == []


def test_module_metadata_and_options():
    module = DefaultCredsModule()
    assert module.id == "web.cred.default-creds"
    assert module.phase is Phase.CREDACCESS
    assert module.impact is Impact.STATE_CHANGING
    assert module.attack_ids == ("T1078.004",)

    options = {}
    for names, kwargs in module.options:
        for name in names:
            options[name] = kwargs
    assert options["--login-path"]["default"] is None
    assert options["--lockout-threshold"]["default"] == 5
    assert options["--lockout-threshold"]["type"] is int
    assert options["--failure-marker"]["default"] is None


def test_no_tech_nodes_emits_guidance_and_zero_http():
    ctx = _ctx()
    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        result = DefaultCredsModule().run(ctx)
        mock_cls.assert_not_called()

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "info"
    assert "web.recon.fingerprint" in finding.summary
    assert result.raw["requests_sent"] == 0
    assert result.raw["attempt_count"] == 0


def test_unmatched_tech_emits_guidance_and_zero_http():
    graph = _graph_with_techs("nginx")
    ctx = _ctx(graph=graph)
    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        result = DefaultCredsModule().run(ctx)
        mock_cls.assert_not_called()

    assert result.findings[0].severity == "info"
    assert "web.recon.fingerprint" in result.findings[0].summary


def test_wordpress_probe_success_finding_graph_and_credential():
    base_url = "https://target.local"
    graph = _graph_with_techs("WordPress", base_url=base_url)
    store = CredentialStore()
    ctx = _ctx(graph=graph, store=store)
    calls = []

    def fake_request(method, path, **kwargs):
        calls.append((method, path, kwargs))
        return _resp(302)

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DefaultCredsModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.close.assert_called_once()

    # Probes the WordPress profile once (first credential succeeds, then stops).
    assert len(calls) == 1
    method, path, kwargs = calls[0]
    assert (method, path) == ("POST", "/wp-login.php")
    assert kwargs["data"] == {"log": "admin", "pwd": "admin"}
    assert kwargs["follow_redirects"] is False

    high = [f for f in result.findings if f.severity == "high"]
    assert len(high) == 1
    assert high[0].data["username"] == "admin"
    assert high[0].data["password"] == "admin"
    assert high[0].data["technology"] == "WordPress"
    assert high[0].data["login_path"] == "/wp-login.php"
    assert high[0].data["status_code"] == 302

    creds = store.all_credentials()
    assert len(creds) == 1
    cred = creds[0]
    assert cred.principal == "admin"
    assert cred.secret == "admin"
    assert cred.domain == base_url
    assert cred.kind is CredKind.PASSWORD
    assert cred.source_module == "web.cred.default-creds"

    vulns = graph.all_nodes(kind=WebNodeKind.VULNERABILITY)
    assert len(vulns) == 1
    vuln = vulns[0]
    assert "WordPress" in vuln.name
    assert vuln.properties["technology"] == "WordPress"
    assert vuln.properties["login_path"] == "/wp-login.php"

    app_id = webapp_id(base_url)
    vuln_edges = [
        e
        for e in graph.edges_from(app_id)
        if e.kind == WebEdgeKind.VULNERABLE_TO
    ]
    assert len(vuln_edges) == 1
    assert vuln_edges[0].target == vuln.id
    assert vuln_edges[0].source_module == "web.cred.default-creds"

    mutated_ids = {m.id for m in result.graph_mutations if hasattr(m, "kind") and not hasattr(m, "source")}
    assert vuln.id in mutated_ids
    assert any(
        getattr(m, "source", None) == app_id
        and getattr(m, "target", None) == vuln.id
        and getattr(m, "kind", None) == WebEdgeKind.VULNERABLE_TO
        for m in result.graph_mutations
    )
    assert result.raw["attempted"] == 1
    assert result.raw["successes"] == 1


def test_skips_remaining_credentials_for_profile_after_first_success():
    graph = _graph_with_techs("WordPress")
    ctx = _ctx(graph=graph, scope=_scope(True, 0))  # cap 3
    attempted = []

    def fake_request(method, path, **kwargs):
        attempted.append((kwargs["data"]["log"], kwargs["data"]["pwd"]))
        if len(attempted) == 1:
            return _resp(200, "Invalid credentials")
        return _resp(302)

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DefaultCredsModule().run(ctx)

    # First cred failed, second succeeded -> third/fourth never attempted.
    assert len(attempted) == 2
    assert len(result.findings) == 1
    assert result.findings[0].data["password"] == attempted[1][1]


def test_lockout_cap_enforced_per_username():
    graph = _graph_with_techs("WordPress")
    ctx = _ctx(graph=graph)  # threshold 5, margin 2 -> cap 3

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(200, "Invalid credentials")
        result = DefaultCredsModule().run(ctx)
        assert client.request.call_count == 3
        client.close.assert_called_once()

    assert result.findings == []
    assert result.raw["attempted"] == 3
    assert result.raw["successes"] == 0

    # Explicit low threshold reduces the cap (max(1, 2 - 2) == 1).
    ctx_low = _ctx(graph=graph, params={"lockout_threshold": 2})
    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(200, "Invalid credentials")
        DefaultCredsModule().run(ctx_low)
        assert client.request.call_count == 1


def test_lockout_cap_scoped_per_path_and_username(monkeypatch):
    from froot.domains.web.modules.cred import default_creds as default_creds_module

    wp = next(p for p in DEFAULT_CRED_PROFILES if p.technology == "WordPress")
    custom_wp = DefaultCredProfile(
        technology=wp.technology,
        login_path=wp.login_path,
        username_field=wp.username_field,
        password_field=wp.password_field,
        credentials=(
            ("admin", "admin"),
            ("admin", "password"),
            ("editor", "secret"),
            ("editor", "editor"),
        ),
    )
    monkeypatch.setattr(
        default_creds_module,
        "DEFAULT_CRED_PROFILES",
        (custom_wp,) + tuple(
            p for p in DEFAULT_CRED_PROFILES if p.technology != "WordPress"
        ),
    )
    graph = _graph_with_techs("WordPress", "Joomla")
    # threshold 3, default margin 2 -> cap 1 per (path, username).
    ctx = _ctx(graph=graph, params={"lockout_threshold": 3})
    module = DefaultCredsModule()

    planned = [
        (username, password, path)
        for _, username, password, path in module._planned_attempts(ctx)
    ]
    assert planned == [
        ("admin", "admin", "/wp-login.php"),
        ("editor", "secret", "/wp-login.php"),
        ("admin", "admin", "/administrator/index.php"),
    ]

    attempted = []

    def fake_request(method, path, **kwargs):
        attempted.append((path, kwargs["data"]))
        return _resp(200, "Invalid credentials")

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = module.run(ctx)

    assert attempted == [
        ("/wp-login.php", {"log": "admin", "pwd": "admin"}),
        ("/wp-login.php", {"log": "editor", "pwd": "secret"}),
        (
            "/administrator/index.php",
            {"username": "admin", "passwd": "admin"},
        ),
    ]
    assert result.raw["attempted"] == 3
    assert result.raw["successes"] == 0


def test_login_path_and_failure_marker_overrides():
    graph = _graph_with_techs("WordPress")
    ctx = _ctx(
        graph=graph,
        params={
            "login_path": "/custom-login",
            "failure_marker": "account locked",
        },
    )

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(302, "Account locked")
        result = DefaultCredsModule().run(ctx)

        # All capped attempts fail because the custom marker overrides 3xx success.
        assert client.request.call_count == 3
        args, kwargs = client.request.call_args
        assert args[:2] == ("POST", "/custom-login")
        assert kwargs["data"] == {"log": "admin", "pwd": "admin123"}
        assert kwargs["follow_redirects"] is False

    assert result.findings == []
    assert result.raw["successes"] == 0


def test_dry_run_no_network_and_no_secrets_in_summaries():
    graph = _graph_with_techs("WordPress")
    ctx = _ctx(graph=graph)
    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        result = DefaultCredsModule().dry_run(ctx)
        mock_cls.assert_not_called()

    assert result.raw["profiles"] == ["WordPress"]
    assert result.raw["paths"] == ["/wp-login.php"]
    assert result.raw["attempt_count"] == 3  # cap 3 of 4 credentials
    assert result.raw["cap"] == 3
    assert result.raw["requests_sent"] == 0

    assert result.findings
    for finding in result.findings:
        assert "no requests" in finding.summary.lower()
        for _username, password in DEFAULT_CRED_PROFILES[0].credentials:
            assert password not in finding.summary
    combined = repr([f.data for f in result.findings]) + repr(result.raw)
    for _username, password in DEFAULT_CRED_PROFILES[0].credentials:
        if password not in {"admin"}:
            assert password not in combined


def test_dry_run_without_matching_tech_reports_guidance():
    ctx = _ctx()
    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        result = DefaultCredsModule().dry_run(ctx)
        mock_cls.assert_not_called()

    assert result.findings[0].severity == "info"
    assert "web.recon.fingerprint" in result.findings[0].summary
    assert result.raw["attempt_count"] == 0
    assert result.raw["requests_sent"] == 0


def test_run_continues_after_http_error_and_closes_client():
    graph = _graph_with_techs("WordPress")
    ctx = _ctx(graph=graph)
    calls = []

    def fake_request(method, path, **kwargs):
        calls.append(kwargs["data"])
        if len(calls) == 1:
            raise HttpError("boom")
        return _resp(302)

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DefaultCredsModule().run(ctx)

        client.close.assert_called_once()

    assert len(calls) == 2
    assert result.raw["successes"] == 1
    assert result.findings[0].severity == "high"


def test_success_on_one_profile_does_not_stop_another_profile():
    graph = _graph_with_techs("WordPress", "Jenkins")
    ctx = _ctx(graph=graph, scope=_scope(False, 2))  # unlimited
    seen = []

    def fake_request(method, path, **kwargs):
        seen.append((method, path))
        return _resp(302)

    with patch(
        "froot.domains.web.modules.cred.default_creds.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = DefaultCredsModule().run(ctx)

    assert seen == [
        ("POST", "/wp-login.php"),
        ("POST", "/j_spring_security_check"),
    ]
    assert result.raw["successes"] == 2
    assert len(graph.all_nodes(kind=WebNodeKind.VULNERABILITY)) == 2
