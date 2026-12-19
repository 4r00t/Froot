"""web.enum.headers — flag missing HTTP security response headers.

Read-only enumeration module: inspects the response headers from GET / and
reports missing hardening headers with a severity per header. HSTS is only
meaningful for HTTPS targets, so it is skipped for plain HTTP URLs.
"""
from __future__ import annotations

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.web.proto.http_client import HttpClient

# lowercase header -> (severity, canonical label)
REQUIRED_SECURITY_HEADERS: dict[str, tuple[str, str]] = {
    "content-security-policy": ("medium", "Content-Security-Policy"),
    "strict-transport-security": ("medium", "Strict-Transport-Security"),
    "x-frame-options": ("medium", "X-Frame-Options"),
    "x-content-type-options": ("low", "X-Content-Type-Options"),
    "referrer-policy": ("low", "Referrer-Policy"),
    "permissions-policy": ("low", "Permissions-Policy"),
}


def _requires_hsts(base_url: str) -> bool:
    return (base_url or "").lower().startswith("https://")


def _present_header_names(headers: dict | None) -> set[str]:
    if not headers:
        return set()
    return {str(name).lower() for name in headers}


def missing_security_headers(
    headers: dict, base_url: str
) -> list[tuple[str, str, str]]:
    """Return ``(header, severity, label)`` for each required header absent.

    Header matching is case-insensitive. ``strict-transport-security`` is
    only required when ``base_url`` uses ``https://``.
    """
    present = _present_header_names(headers)
    require_hsts = _requires_hsts(base_url)
    missing: list[tuple[str, str, str]] = []
    for header, (severity, label) in REQUIRED_SECURITY_HEADERS.items():
        if header == "strict-transport-security" and not require_hsts:
            continue
        if header not in present:
            missing.append((header, severity, label))
    return missing


class SecurityHeadersModule(Module):
    id = "web.enum.headers"
    phase = Phase.ENUM
    impact = Impact.READ_ONLY
    attack_ids = ("T1595.002",)
    summary = "Enumerate missing HTTP security response headers"
    mirrors = ""

    def run(self, ctx: ModuleContext) -> ModuleResult:
        base_url = ctx.require_target()
        client = HttpClient(ctx.auth).connect()
        try:
            resp = client.request("GET", "/")
        finally:
            client.close()

        headers = resp.headers or {}
        missing = missing_security_headers(headers, base_url)
        findings = [
            Finding(
                summary=f"missing security header: {label}",
                severity=severity,
                data={"header": header},
            )
            for header, severity, label in missing
        ]

        present_names = _present_header_names(headers)
        require_hsts = _requires_hsts(base_url)
        checked = [
            header
            for header in REQUIRED_SECURITY_HEADERS
            if require_hsts or header != "strict-transport-security"
        ]
        present = [header for header in checked if header in present_names]
        missing_names = [header for header, _, _ in missing]

        return ModuleResult(
            findings=findings,
            raw={"present": present, "missing": missing_names},
        )


default_registry.register(SecurityHeadersModule())
