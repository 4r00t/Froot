"""Tests for login helpers and web.access.login-bruteforce (Task 7)."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.model.login import (
    DEFAULT_FAILURE_MARKERS,
    attempt_limit,
    is_login_success,
    parse_candidates,
)
from froot.domains.web.modules.access.login_bruteforce import LoginBruteforceModule
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpError, HttpResponse
from froot.model.graph import GraphStore
from froot.store.credentials import CredKind, CredentialStore


def _scope(enabled: bool = True, margin: int = 2):
    return SimpleNamespace(
        config=SimpleNamespace(
            lockout_guard_enabled=enabled,
            lockout_threshold_margin=margin,
        )
    )


def _ctx(
    *,
    params: dict | None = None,
    username: str | None = "alice",
    password: str | None = "s3cret-pw",
    scope=None,
    store=None,
    base_url: str = "https://target.local",
) -> ModuleContext:
    auth = WebAuthContext(
        base_url=base_url, username=username, password=password
    )
    return ModuleContext(
        targets=[base_url],
        params=params or {},
        auth=auth,
        store=store,
        graph=GraphStore(":memory:"),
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
        url="https://target.local/login",
    )


def test_default_failure_markers_exact():
    assert DEFAULT_FAILURE_MARKERS == (
        "invalid password",
        "invalid credentials",
        "incorrect",
        "login failed",
        "authentication failed",
        "bad credentials",
    )


def test_parse_candidates_comma_separated_and_empty():
    assert parse_candidates(None) == []
    assert parse_candidates("") == []
    assert parse_candidates(" , , ") == []
    assert parse_candidates("alice, bob ,carol") == ["alice", "bob", "carol"]


def test_attempt_limit_uses_scope_config():
    assert attempt_limit(_ctx(scope=_scope(True, 2)), threshold=5) == 3
    assert attempt_limit(_ctx(scope=_scope(True, 0)), threshold=5) == 5
    assert attempt_limit(_ctx(scope=_scope(False, 2)), threshold=5) is None
    # Never drops below one attempt per username.
    assert attempt_limit(_ctx(scope=_scope(True, 4)), threshold=5) == 1


def test_attempt_limit_falls_back_when_scope_or_config_absent():
    # No scope at all behaves like enabled guard with margin 2.
    assert attempt_limit(_ctx(scope=None), threshold=5) == 3
    # Scope without a config attribute behaves the same way.
    assert attempt_limit(_ctx(scope=SimpleNamespace()), threshold=5) == 3


def test_is_login_success_default_heuristics():
    assert is_login_success(_resp(302)) is True
    assert is_login_success(_resp(200)) is True
    assert is_login_success(_resp(200, "Invalid Password")) is False
    assert is_login_success(_resp(200, "login failed, try again")) is False
    assert is_login_success(_resp(401)) is False
    assert is_login_success(_resp(500, "ok")) is False
    for marker in DEFAULT_FAILURE_MARKERS:
        assert is_login_success(_resp(200, f"Error: {marker}")) is False


def test_is_login_success_custom_failure_marker_overrides_status():
    # Custom marker present -> failure even on a 2xx/3xx response.
    assert is_login_success(_resp(200, "Account LOCKED"), failure_marker="account locked") is False
    assert is_login_success(_resp(302, "Account locked"), failure_marker="account locked") is False
    # Custom marker absent -> success even on a 4xx response (overrides heuristic).
    assert is_login_success(_resp(401, "Welcome back"), failure_marker="account locked") is True
    # Default marker ignored once a custom marker is supplied.
    assert is_login_success(_resp(200, "invalid credentials"), failure_marker="account locked") is True


def test_module_metadata_and_options():
    module = LoginBruteforceModule()
    assert module.id == "web.access.login-bruteforce"
    assert module.phase is Phase.ACCESS
    assert module.impact is Impact.STATE_CHANGING
    assert module.attack_ids == ("T1110.003",)

    options = {}
    for names, kwargs in module.options:
        for name in names:
            options[name] = kwargs
    assert options["--login-path"]["default"] == "/login"
    assert options["--username-field"]["default"] == "username"
    assert options["--password-field"]["default"] == "password"
    assert options["--usernames"]["default"] is None
    assert options["--passwords"]["default"] is None
    assert options["--failure-marker"]["default"] is None
    assert options["--lockout-threshold"]["default"] == 5
    assert options["--lockout-threshold"]["type"] is int


def test_planned_attempts_defaults_to_auth_credentials():
    ctx = _ctx(scope=_scope(True, 2))
    assert LoginBruteforceModule()._planned_attempts(ctx) == [
        ("alice", "s3cret-pw", "/login")
    ]


def test_planned_attempts_caps_per_username_and_dedupes():
    ctx = _ctx(
        scope=_scope(True, 2),
        params={
            "usernames": "alice, alice, bob",
            "passwords": "p1, p1, p2, p3, p4",
            "lockout_threshold": 5,
        },
    )
    planned = LoginBruteforceModule()._planned_attempts(ctx)
    assert planned == [
        ("alice", "p1", "/login"),
        ("alice", "p2", "/login"),
        ("alice", "p3", "/login"),
        ("bob", "p1", "/login"),
        ("bob", "p2", "/login"),
        ("bob", "p3", "/login"),
    ]


def test_planned_attempts_uncapped_when_guard_disabled():
    ctx = _ctx(
        scope=_scope(False, 2),
        params={"usernames": "alice,bob", "passwords": "p1,p2,p3,p4"},
    )
    planned = LoginBruteforceModule()._planned_attempts(ctx)
    assert len(planned) == 8
    assert planned[0] == ("alice", "p1", "/login")
    assert planned[-1] == ("bob", "p4", "/login")


def test_planned_attempts_uses_custom_path_and_ignores_missing_auth():
    ctx = _ctx(
        username=None,
        password=None,
        params={
            "login_path": "/signin",
            "usernames": "root",
            "passwords": "toor",
        },
    )
    assert LoginBruteforceModule()._planned_attempts(ctx) == [
        ("root", "toor", "/signin")
    ]
    assert LoginBruteforceModule()._planned_attempts(_ctx(username=None, password=None)) == []


def test_dry_run_sends_no_http_and_hides_passwords():
    ctx = _ctx(
        scope=_scope(True, 2),
        params={
            "usernames": "alice,bob",
            "passwords": "SuperSecretPw1,SuperSecretPw2",
        },
    )
    with patch(
        "froot.domains.web.modules.access.login_bruteforce.HttpClient"
    ) as mock_cls:
        result = LoginBruteforceModule().dry_run(ctx)
        mock_cls.assert_not_called()

    assert result.raw["paths"] == ["/login"]
    assert result.raw["username_count"] == 2
    assert result.raw["attempt_count"] == 4  # 2 per user (cap 3, only 2 passwords)
    assert result.raw["cap"] == 3
    assert result.raw["requests_sent"] == 0

    assert result.findings
    for finding in result.findings:
        assert "SuperSecretPw1" not in finding.summary
        assert "SuperSecretPw2" not in finding.summary
        assert "SuperSecretPw1" not in repr(finding.data)
    assert "no requests" in " ".join(f.summary for f in result.findings).lower()


def test_dry_run_reports_disabled_guard_cap_as_none():
    ctx = _ctx(
        scope=_scope(False, 2),
        params={"usernames": "alice", "passwords": "p1,p2,p3,p4"},
    )
    with patch(
        "froot.domains.web.modules.access.login_bruteforce.HttpClient"
    ) as mock_cls:
        result = LoginBruteforceModule().dry_run(ctx)
        mock_cls.assert_not_called()
    assert result.raw["cap"] is None
    assert result.raw["attempt_count"] == 4


def test_run_success_stops_passwords_for_user_registers_credential_and_continues():
    store = CredentialStore()
    ctx = _ctx(
        scope=_scope(True, 2),
        store=store,
        params={
            "usernames": "alice,bob",
            "passwords": "wrong,right,never",
            "lockout_threshold": 5,
        },
    )
    calls = []

    def fake_request(method, path, **kwargs):
        data = kwargs["data"]
        calls.append((method, path, data, kwargs))
        if data["password"] == "right":
            return _resp(302)
        if data["username"] == "bob" and data["password"] == "wrong":
            return _resp(200, "Incorrect password")
        return _resp(200, "Invalid credentials")

    with patch(
        "froot.domains.web.modules.access.login_bruteforce.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = LoginBruteforceModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.close.assert_called_once()

    # Alice stops after her success (never tries "never"); Bob gets his full capped run.
    assert [(c[2]["username"], c[2]["password"]) for c in calls] == [
        ("alice", "wrong"),
        ("alice", "right"),
        ("bob", "wrong"),
        ("bob", "right"),
    ]
    assert all(c[0] == "POST" and c[1] == "/login" for c in calls)
    assert all(c[3].get("follow_redirects") is False for c in calls)

    high = [f for f in result.findings if f.severity == "high"]
    assert len(high) == 2
    assert {(f.data["username"], f.data["password"], f.data["status_code"]) for f in high} == {
        ("alice", "right", 302),
        ("bob", "right", 302),
    }

    creds = store.all_credentials()
    assert len(creds) == 2
    by_principal = {c.principal: c for c in creds}
    assert by_principal["alice"].kind is CredKind.PASSWORD
    assert by_principal["alice"].secret == "right"
    assert by_principal["alice"].source_module == "web.access.login-bruteforce"
    assert by_principal["alice"].domain == "https://target.local"
    assert by_principal["bob"].secret == "right"


def test_run_handles_none_store_and_custom_fields_and_marker():
    ctx = _ctx(
        scope=_scope(False, 2),
        store=None,
        params={
            "login_path": "/signin",
            "username_field": "user",
            "password_field": "pass",
            "usernames": "root",
            "passwords": "toor",
            "failure_marker": "account locked",
        },
    )
    with patch(
        "froot.domains.web.modules.access.login_bruteforce.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(200, "Account locked")
        result = LoginBruteforceModule().run(ctx)

        _, kwargs = client.request.call_args
        assert client.request.call_args.args[:2] == ("POST", "/signin")
        assert kwargs["data"] == {"user": "root", "pass": "toor"}
        assert kwargs["follow_redirects"] is False

    assert result.findings == []
    client.close.assert_called_once()


def test_run_continues_after_http_error_and_always_closes_client():
    ctx = _ctx(
        scope=_scope(False, 2),
        params={"usernames": "alice", "passwords": "one,2,two"},
    )

    def fake_request(method, path, **kwargs):
        if kwargs["data"]["password"] == "one":
            raise HttpError("connection reset")
        return _resp(302)

    with patch(
        "froot.domains.web.modules.access.login_bruteforce.HttpClient"
    ) as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.side_effect = fake_request
        result = LoginBruteforceModule().run(ctx)

        assert client.request.call_count == 2
        client.close.assert_called_once()

    assert len(result.findings) == 1
    assert result.findings[0].data["password"] == "2"
    assert result.findings[0].severity == "high"
