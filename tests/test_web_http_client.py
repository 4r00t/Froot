"""Tests for the web domain's HTTP transport and CLI flag wiring."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, call

import click
import pytest
import requests
from click.testing import CliRunner

from froot.domains.web.cli.auth_flags import build_web_auth, web_auth_options
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpClient, HttpError


def _fake_response(status_code: int = 200, url: str = "https://target.local/") -> SimpleNamespace:
    return SimpleNamespace(status_code=status_code, headers={"Content-Type": "text/plain"}, text="ok", url=url)


def test_auth_headers_cookies_and_basic_auth_configured():
    auth = WebAuthContext(
        base_url="https://target.local",
        username="alice",
        password="secret",
        session_cookie="sid=abc123; theme=dark",
        bearer_token="tok",
        api_key="key",
    )
    client = HttpClient(auth).connect()
    try:
        session = client._session
        assert session.headers["Authorization"] == "Bearer tok"
        assert session.headers["X-API-Key"] == "key"
        assert session.auth == ("alice", "secret")
        assert session.cookies.get("sid") == "abc123"
        assert session.cookies.get("theme") == "dark"
    finally:
        client.close()


def test_transport_fields_default_from_auth_and_override():
    auth = WebAuthContext(
        base_url="https://target.local",
        anonymous=True,
        verify_tls=False,
        proxy="http://127.0.0.1:8080",
    )
    client = HttpClient(auth)
    assert client.verify_tls is False
    assert client.proxy == "http://127.0.0.1:8080"
    assert client.timeout == 10.0
    assert client.follow_redirects is True
    assert client.max_retries == 2
    assert client.backoff_factor == 0.5

    session = client.connect()._session
    try:
        assert session.verify is False
        assert session.proxies == {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
    finally:
        client.close()

    overridden = HttpClient(auth, verify_tls=True, proxy="http://127.0.0.1:9090", follow_redirects=False)
    assert overridden.verify_tls is True
    assert overridden.proxy == "http://127.0.0.1:9090"
    assert overridden.follow_redirects is False
    session = overridden.connect()._session
    try:
        assert session.verify is True
        assert session.proxies == {"http": "http://127.0.0.1:9090", "https": "http://127.0.0.1:9090"}
    finally:
        overridden.close()


def test_no_proxy_leaves_session_proxies_empty_for_env_resolution():
    client = HttpClient(WebAuthContext(base_url="https://target.local", anonymous=True))
    session = client.connect()._session
    try:
        assert session.proxies == {}
    finally:
        client.close()


def test_follow_redirects_configurable_per_request():
    client = HttpClient(WebAuthContext(base_url="https://target.local", anonymous=True))
    client._session = MagicMock()
    client._session.request.return_value = _fake_response()

    client.request("GET", "/a")
    assert client._session.request.call_args.kwargs["allow_redirects"] is True

    client.request("GET", "/a", follow_redirects=False)
    assert client._session.request.call_args.kwargs["allow_redirects"] is False


def test_timeout_and_proxy_forwarded():
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        verify_tls=True,
        timeout=3.0,
    )
    client._session = MagicMock()
    client._session.request.return_value = _fake_response()

    client.request(
        "POST",
        "/submit",
        timeout=1.5,
        verify=False,
        proxies={"https": "http://127.0.0.1:8080"},
    )
    kwargs = client._session.request.call_args.kwargs
    assert kwargs["timeout"] == 1.5
    assert kwargs["verify"] is False
    assert kwargs["proxies"] == {"https": "http://127.0.0.1:8080"}

    client.request("GET", "/plain")
    kwargs = client._session.request.call_args.kwargs
    assert kwargs["timeout"] == 3.0
    assert kwargs["verify"] is True


def test_connection_errors_retry_then_succeed_with_backoff():
    sleep = MagicMock()
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        max_retries=2,
        backoff_factor=0.5,
        sleep=sleep,
    )
    client._session = MagicMock()
    client._session.request.side_effect = [
        requests.exceptions.ConnectionError("boom"),
        requests.exceptions.Timeout("slow"),
        _fake_response(200, "https://target.local/flaky"),
    ]

    response = client.request("GET", "/flaky")
    assert response.status_code == 200
    assert client._session.request.call_count == 3
    assert sleep.call_args_list == [call(0.5), call(1.0)]


def test_retry_exhaustion_raises_http_error():
    sleep = MagicMock()
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        max_retries=2,
        backoff_factor=0.5,
        sleep=sleep,
    )
    client._session = MagicMock()
    client._session.request.side_effect = requests.exceptions.ConnectionError("boom")

    with pytest.raises(HttpError):
        client.request("GET", "/down")
    assert client._session.request.call_count == 3
    assert sleep.call_args_list == [call(0.5), call(1.0)]


def test_post_timeout_is_not_retried_but_get_timeout_is():
    sleep = MagicMock()
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        max_retries=2,
        backoff_factor=0.5,
        sleep=sleep,
    )
    client._session = MagicMock()
    client._session.request.side_effect = requests.exceptions.Timeout("slow")

    with pytest.raises(HttpError, match=r"POST .* failed after 1 attempts: slow"):
        client.request("POST", "/login")
    assert client._session.request.call_count == 1
    assert sleep.call_count == 0

    client._session.request.reset_mock(side_effect=True)
    client._session.request.side_effect = requests.exceptions.Timeout("slow")
    with pytest.raises(HttpError, match=r"GET .* failed after 3 attempts: slow"):
        client.request("GET", "/slow")
    assert client._session.request.call_count == 3
    assert sleep.call_args_list == [call(0.5), call(1.0)]


def test_non_retryable_http_errors_raise_for_post():
    sleep = MagicMock()
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        max_retries=2,
        sleep=sleep,
    )
    client._session = MagicMock()
    client._session.request.side_effect = requests.exceptions.InvalidURL("bad")

    with pytest.raises(requests.exceptions.InvalidURL):
        client.request("POST", "/login")
    assert client._session.request.call_count == 1
    assert sleep.call_count == 0


def test_non_connection_errors_are_not_retried():
    sleep = MagicMock()
    client = HttpClient(
        WebAuthContext(base_url="https://target.local", anonymous=True),
        max_retries=2,
        sleep=sleep,
    )
    client._session = MagicMock()
    client._session.request.side_effect = ValueError("bad request setup")

    with pytest.raises(ValueError):
        client.request("GET", "/bad")
    assert client._session.request.call_count == 1
    assert sleep.call_count == 0


def test_base_url_query_preserved_for_empty_path():
    client = HttpClient(
        WebAuthContext(base_url="https://target.local/app?tenant=acme", anonymous=True)
    )
    client._session = MagicMock()
    client._session.request.return_value = _fake_response()

    client.request("GET", "")
    assert client._session.request.call_args.args[1] == "https://target.local/app?tenant=acme"

    client.request("GET", "https://other.local/absolute")
    assert client._session.request.call_args.args[1] == "https://other.local/absolute"


def test_auth_from_cli_keeps_transport_for_anonymous():
    auth = WebAuthContext.from_cli(
        base_url="https://target.local",
        anonymous=True,
        verify_tls=False,
        proxy="http://127.0.0.1:8080",
    )
    assert auth.anonymous is True
    assert auth.verify_tls is False
    assert auth.proxy == "http://127.0.0.1:8080"

    auth = WebAuthContext.from_cli(
        base_url="https://target.local",
        password="secret",
        verify_tls=False,
        proxy="http://127.0.0.1:8080",
    )
    assert auth.verify_tls is False
    assert auth.proxy == "http://127.0.0.1:8080"

    auth = WebAuthContext.from_cli(base_url="https://target.local", anonymous=True)
    assert auth.verify_tls is True
    assert auth.proxy is None


def test_web_cli_flags_map_insecure_and_proxy():
    @click.command()
    @click.argument("base_url")
    @web_auth_options
    def _cmd(base_url, username, password, session_cookie, bearer_token, api_key, anonymous, insecure, proxy):
        auth = build_web_auth(
            base_url=base_url, username=username, password=password, session_cookie=session_cookie,
            bearer_token=bearer_token, api_key=api_key, anonymous=anonymous,
            insecure=insecure, proxy=proxy,
        )
        click.echo(f"{auth.verify_tls}|{auth.proxy}")

    result = CliRunner().invoke(
        _cmd,
        ["https://target.local", "--anonymous", "--insecure", "--proxy", "http://127.0.0.1:8080"],
    )
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "False|http://127.0.0.1:8080"
