"""CLI-level coverage for the web domain's command wiring (Task 9).

Covers discovery at import/register time (so `froot web enum headers` exists
in the already-built Click tree), the `all` sweep for a web phase, and the
raw `froot web http request METHOD URL` utility. Every HTTP call is mocked;
nothing here touches the network.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from unittest.mock import patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.domains.web.proto.http_client import HttpResponse

URL = "https://app.lab.local/login"
BASE_URL = "https://app.lab.local"


def _engagement_file(tmp_path: Path, hosts: list[str] | None = None) -> Path:
    now = dt.datetime.now(dt.timezone.utc)
    data = {
        "engagement": {
            "id": "ENG-TEST", "authorized_by": "unit test",
            "window": {
                "start": (now - dt.timedelta(days=1)).isoformat(),
                "end": (now + dt.timedelta(days=1)).isoformat(),
            },
            "operators": ["tester"],
        },
        "scope": {"allow": {"hosts": hosts or ["app.lab.local"]}, "deny": []},
        "controls": {
            "require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"],
            "dry_run_default": True,
            "lockout_guard": {"enabled": True, "threshold_margin": 2},
        },
    }
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def _response(
    status_code: int = 200,
    headers: dict | None = None,
    text: str = "",
    url: str = URL,
) -> HttpResponse:
    return HttpResponse(
        status_code=status_code,
        headers=headers or {},
        text=text,
        url=url,
    )


def test_web_cli_discovery_makes_module_commands_available_after_import(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    web_help = runner.invoke(cli, ["web", "--help"])
    assert web_help.exit_code == 0, web_help.output
    assert "enum" in web_help.output
    assert "http" in web_help.output

    headers_help = runner.invoke(cli, ["web", "enum", "headers", "--help"])
    assert headers_help.exit_code == 0, headers_help.output
    assert "Enumerate missing HTTP security response headers" in headers_help.output

    enum_help = runner.invoke(cli, ["web", "enum", "--help"])
    assert enum_help.exit_code == 0, enum_help.output
    for name in ("all", "headers", "endpoints", "directories"):
        assert name in enum_help.output


def test_web_http_request_prints_mocked_response_and_writes_audit(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    response = _response(
        status_code=200,
        headers={"Content-Type": "text/html", "X-Lab": "yes"},
        text="<h1>login form</h1>",
    )
    with patch("froot.domains.web.cli.commands.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = response
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "http", "request", "GET", URL, "--anonymous",
        ])

    assert result.exit_code == 0, result.output
    assert "200" in result.output
    assert "Content-Type: text/html" in result.output
    assert "X-Lab: yes" in result.output
    assert "<h1>login form</h1>" in result.output

    auth = mock_cls.call_args.args[0]
    assert auth.base_url == URL
    assert auth.anonymous is True
    client.request.assert_called_once_with(
        "GET", "",
        data=None, headers={},
        follow_redirects=False, timeout=10.0,
    )
    client.close.assert_called_once()

    audit_path = tmp_path / ".froot" / "audit.jsonl"
    records = [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]
    assert len(records) == 1
    record = records[0]
    assert record["module_id"] == "web.http.request"
    assert record["impact"] == "READ_ONLY"
    assert record["target"] == URL
    assert record["scope_verdict"] == "allowed"
    assert record["result"] == "ok"


def test_web_http_request_forwards_headers_data_redirects_and_timeout(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.web.cli.commands.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _response()
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "http", "request", "POST", URL,
            "--anonymous",
            "--data", "user=admin&pass=x",
            "--header", "X-One: 1",
            "--header", "Accept: application/json",
            "--follow-redirects",
            "--timeout", "2.5",
            "--insecure",
            "--proxy", "http://127.0.0.1:8080",
        ])

    assert result.exit_code == 0, result.output
    auth = mock_cls.call_args.args[0]
    assert auth.verify_tls is False
    assert auth.proxy == "http://127.0.0.1:8080"
    client.request.assert_called_once_with(
        "POST", "",
        data="user=admin&pass=x",
        headers={"X-One": "1", "Accept": "application/json"},
        follow_redirects=True,
        timeout=2.5,
    )


def test_web_http_request_out_of_scope_url_is_refused_before_constructing_client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.web.cli.commands.HttpClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "http", "request", "GET",
            "https://evil.example.com/login", "--anonymous",
        ])

    assert result.exit_code != 0
    assert "not covered by the engagement allowlist" in result.output
    mock_cls.assert_not_called()


def test_web_http_request_rejects_invalid_header_before_network(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.web.cli.commands.HttpClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "http", "request", "GET", URL,
            "--anonymous", "--header", "NotAHeader",
        ])

    assert result.exit_code != 0
    assert "header" in result.output.lower()
    mock_cls.assert_not_called()


def test_web_http_request_requires_auth_choice(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.web.cli.commands.HttpClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "http", "request", "GET", URL,
        ])

    assert result.exit_code != 0
    assert "no credential material" in result.output
    mock_cls.assert_not_called()


def test_web_enum_all_runs_read_only_web_enum_modules_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    not_found = _response(status_code=404, url=f"{BASE_URL}/missing")
    with patch("froot.domains.web.modules.enum.headers.HttpClient") as headers_cls, \
            patch("froot.domains.web.modules.enum.endpoints.HttpClient") as endpoints_cls, \
            patch("froot.domains.web.modules.enum.directories.HttpClient") as directories_cls, \
            patch("froot.domains.web.modules.access.login_bruteforce.HttpClient") as brute_cls, \
            patch("froot.domains.web.modules.cred.default_creds.HttpClient") as cred_cls:
        for cls in (headers_cls, endpoints_cls, directories_cls):
            cls.return_value.connect.return_value.request.return_value = not_found

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "enum", "all", BASE_URL, "--anonymous",
        ])

    assert result.exit_code == 0, result.output
    for module_id in ("web.enum.headers", "web.enum.endpoints", "web.enum.directories"):
        assert f"== {module_id} ==" in result.output
    assert "web.access" not in result.output
    assert "web.cred" not in result.output

    headers_cls.return_value.connect.return_value.request.assert_called_once_with("GET", "/")
    assert endpoints_cls.return_value.connect.return_value.request.called
    assert directories_cls.return_value.connect.return_value.request.called
    brute_cls.assert_not_called()
    cred_cls.assert_not_called()


def test_web_all_with_no_read_only_modules_handles_empty_result(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.web.modules.access.login_bruteforce.HttpClient") as brute_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "web", "access", "all", BASE_URL, "--anonymous",
        ])

    assert result.exit_code == 0, result.output
    assert "no read-only modules registered yet for group 'access'" in result.output
    assert "web.access.login-bruteforce" not in result.output
    brute_cls.assert_not_called()
