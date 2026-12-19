"""Tests for web.enum.headers (Task 4)."""
from __future__ import annotations

from unittest.mock import patch

from froot.core.module import Impact, ModuleContext, Phase
from froot.domains.web.modules.enum.headers import (
    REQUIRED_SECURITY_HEADERS,
    SecurityHeadersModule,
    missing_security_headers,
)
from froot.domains.web.proto.auth import WebAuthContext
from froot.domains.web.proto.http_client import HttpResponse
from froot.model.graph import GraphStore

ALL_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
}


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


def _resp(headers: dict | None = None, url: str = "https://target.local/") -> HttpResponse:
    return HttpResponse(status_code=200, headers=headers or {}, text="", url=url)


def test_module_metadata():
    module = SecurityHeadersModule()
    assert module.id == "web.enum.headers"
    assert module.phase is Phase.ENUM
    assert module.impact is Impact.READ_ONLY
    assert module.attack_ids == ("T1595.002",)


def test_required_security_headers_contract():
    expected = {
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    }
    assert set(REQUIRED_SECURITY_HEADERS) == expected
    for key, value in REQUIRED_SECURITY_HEADERS.items():
        assert key == key.lower()
        severity, label = value
        assert severity in {"info", "low", "medium", "high", "critical"}
        assert label
        assert label.lower() == key


def test_missing_security_headers_emits_severities_and_labels():
    missing = missing_security_headers({}, "https://target.local")
    assert [entry[0] for entry in missing] == list(REQUIRED_SECURITY_HEADERS)
    for header, severity, label in missing:
        assert header == header.lower()
        assert (severity, label) == REQUIRED_SECURITY_HEADERS[header]


def test_missing_security_headers_case_insensitive_matching():
    lower_headers = {key.lower(): value for key, value in ALL_HEADERS.items()}
    assert missing_security_headers(lower_headers, "https://target.local") == []

    mixed_headers = {
        "cOnTeNt-SeCuRiTy-PoLiCy": "default-src 'self'",
        "STRICT-TRANSPORT-SECURITY": "max-age=31536000",
        "x-FRAME-options": "DENY",
        "X-content-TYPE-options": "nosniff",
        "referrer-POLICY": "no-referrer",
        "PERMISSIONS-policy": "geolocation=()",
    }
    assert missing_security_headers(mixed_headers, "https://target.local") == []


def test_missing_security_headers_hsts_ignored_for_http_target():
    headers_without_hsts = {
        key: value
        for key, value in ALL_HEADERS.items()
        if key != "Strict-Transport-Security"
    }
    missing = missing_security_headers(headers_without_hsts, "http://target.local")
    assert missing == []

    missing_https = missing_security_headers(headers_without_hsts, "https://target.local")
    assert [entry[0] for entry in missing_https] == ["strict-transport-security"]


def test_run_all_present_yields_no_findings():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)
    with patch("froot.domains.web.modules.enum.headers.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(ALL_HEADERS)
        result = SecurityHeadersModule().run(ctx)

        mock_cls.assert_called_once_with(ctx.auth)
        mock_cls.return_value.connect.assert_called_once()
        client.request.assert_called_once_with("GET", "/")
        client.close.assert_called_once()

    assert result.findings == []
    assert set(result.raw["present"]) == set(REQUIRED_SECURITY_HEADERS)
    assert result.raw["missing"] == []


def test_run_missing_headers_emit_findings():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph, base_url="http://target.local")
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
    }
    with patch("froot.domains.web.modules.enum.headers.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp(headers, url="http://target.local/")
        result = SecurityHeadersModule().run(ctx)

    expected_missing = [
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ]
    assert result.raw["missing"] == expected_missing
    assert set(result.raw["present"]) == {
        "content-security-policy",
        "x-frame-options",
    }
    assert "strict-transport-security" not in result.raw["missing"]

    findings_by_header = {f.data["header"]: f for f in result.findings}
    assert set(findings_by_header) == set(expected_missing)
    for header, finding in findings_by_header.items():
        severity, label = REQUIRED_SECURITY_HEADERS[header]
        assert finding.severity == severity
        assert finding.summary == f"missing security header: {label}"


def test_run_https_reports_missing_hsts():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)
    with patch("froot.domains.web.modules.enum.headers.HttpClient") as mock_cls:
        client = mock_cls.return_value.connect.return_value
        client.request.return_value = _resp({})
        result = SecurityHeadersModule().run(ctx)

    headers = {f.data["header"] for f in result.findings}
    assert "strict-transport-security" in headers
    assert len(result.findings) == len(REQUIRED_SECURITY_HEADERS)
    assert result.raw["present"] == []
    assert result.raw["missing"] == list(REQUIRED_SECURITY_HEADERS)
