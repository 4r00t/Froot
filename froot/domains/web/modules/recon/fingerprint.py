"""web.recon.fingerprint — identify web technologies from headers and probes.

Mirrors: whatweb / Wappalyzer's passive header fingerprinting plus a few
well-known static-path probes. Read-only recon module.
"""
from __future__ import annotations

import re
from typing import Any

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.web.model.graph_kinds import WebEdgeKind
from froot.domains.web.model.nodes import technology_node, webapp_node
from froot.domains.web.proto.http_client import HttpClient, HttpError
from froot.model.graph import Edge

STATIC_ASSET_PROBES = {
    "/wp-login.php": "WordPress",
    "/administrator/manifests/files/joomla.xml": "Joomla",
    "/sites/default/files/": "Drupal",
}

_COOKIE_TECHNOLOGIES = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
}

_COOKIE_SECURITY_FLAGS = ("Secure", "HttpOnly", "SameSite")

_PRODUCT_VERSION_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*)\s*/\s*([0-9][^\s,;()]*)")


def _get_header(headers: dict, name: str) -> Any:
    """Fetch a header case-insensitively."""
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return value
    return None


def _header_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def _split_set_cookie(value: Any) -> list[str]:
    """Split one or more Set-Cookie header values into individual cookies.

    Handles both repeated header lists and comma-joined headers from
    ``dict(resp.headers)``, without splitting on the comma inside an
    ``Expires=Wed, 21 Oct 2015 ...`` attribute.
    """
    cookies: list[str] = []
    for raw in _header_values(value):
        for part in re.split(r",\s*(?=[^;,=\s]+=)", raw):
            part = part.strip()
            if part:
                cookies.append(part)
    return cookies


def _cookie_name(cookie: str) -> str:
    first = cookie.split(";", 1)[0]
    return first.split("=", 1)[0].strip()


def identify_technologies(headers: dict) -> list[dict]:
    """Identify technologies from Server, X-Powered-By, and Set-Cookie names.

    Each result is ``{"name", "version", "evidence"}``; version is an empty
    string when it cannot be determined from the header. Duplicate technology
    names are collapsed to the first (most informative) detection.
    """
    findings: list[dict] = []
    seen: set[str] = set()

    def add(name: str, version: str, evidence: str) -> None:
        key = name.lower()
        if not name or key in seen:
            return
        seen.add(key)
        findings.append({"name": name, "version": version, "evidence": evidence})

    for header_name in ("Server", "X-Powered-By"):
        for raw in _header_values(_get_header(headers, header_name)):
            raw = raw.strip()
            if not raw:
                continue
            match = _PRODUCT_VERSION_RE.search(raw)
            if match:
                add(match.group(1), match.group(2), f"{header_name}: {raw}")
            else:
                # Still useful ("Express", "ASP.NET"), just without a version.
                product = raw.split()[0].strip(",;")
                add(product, "", f"{header_name}: {raw}")

    for cookie in _split_set_cookie(_get_header(headers, "Set-Cookie")):
        name = _cookie_name(cookie)
        technology = _COOKIE_TECHNOLOGIES.get(name.lower())
        if technology:
            add(technology, "", f"Set-Cookie: {name}")

    return findings


def cookie_flag_findings(headers: dict) -> list[Finding]:
    """Emit one low-severity Finding per cookie missing security flags."""
    findings: list[Finding] = []
    for cookie in _split_set_cookie(_get_header(headers, "Set-Cookie")):
        segments = [part.strip() for part in cookie.split(";")]
        name = _cookie_name(cookie)
        if not name:
            continue
        present: set[str] = set()
        for segment in segments[1:]:
            if not segment:
                continue
            attr = segment.split("=", 1)[0].strip().lower()
            if attr == "secure":
                present.add("Secure")
            elif attr == "httponly":
                present.add("HttpOnly")
            elif attr == "samesite":
                present.add("SameSite")

        missing = [flag for flag in _COOKIE_SECURITY_FLAGS if flag not in present]
        if not missing:
            continue
        findings.append(
            Finding(
                summary=f"Cookie '{name}' missing security flags: {', '.join(missing)}",
                severity="low",
                data={"cookie": name, "missing": missing},
            )
        )
    return findings


class FingerprintModule(Module):
    id = "web.recon.fingerprint"
    phase = Phase.RECON
    impact = Impact.READ_ONLY
    attack_ids = ("T1595.002",)
    summary = "Fingerprint web technologies from headers and static asset probes"
    mirrors = "whatweb / Wappalyzer"
    produces = ("GRAPH_POPULATED",)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        base_url = ctx.require_target()
        client = HttpClient(ctx.auth).connect()
        findings: list[Finding] = []
        nodes: list[Any] = []
        edges: list[Edge] = []
        try:
            root = client.request("GET", "/", follow_redirects=True)
            app = webapp_node(
                base_url,
                {
                    "status_code": root.status_code,
                    "url": root.url,
                },
            )
            nodes.append(app)
            ctx.graph.upsert_node(app)
            findings.append(
                Finding(
                    summary=f"Web application at {base_url} responded {root.status_code}",
                    data={"url": root.url, "status_code": root.status_code},
                )
            )

            detected = identify_technologies(root.headers or {})
            for path, tech_name in STATIC_ASSET_PROBES.items():
                try:
                    probe = client.request("GET", path, follow_redirects=False)
                except HttpError:
                    continue
                if 200 <= probe.status_code < 400:
                    detected.append(
                        {
                            "name": tech_name,
                            "version": "",
                            "evidence": f"GET {path} -> {probe.status_code}",
                        }
                    )
        finally:
            client.close()

        seen_tech_ids: set[str] = set()
        for tech in detected:
            node = technology_node(
                tech["name"],
                {
                    "version": tech.get("version", ""),
                    "evidence": tech.get("evidence", ""),
                },
            )
            if node.id in seen_tech_ids:
                continue
            seen_tech_ids.add(node.id)
            nodes.append(node)
            ctx.graph.upsert_node(node)

            edge = Edge(
                source=app.id,
                target=node.id,
                kind=WebEdgeKind.USES_TECH,
                source_module=self.id,
            )
            edges.append(edge)
            ctx.graph.upsert_edge(edge)

            label = f"{tech['name']} {tech.get('version', '')}".strip()
            findings.append(
                Finding(
                    summary=f"Detected technology: {label}",
                    data=dict(tech),
                )
            )

        findings.extend(cookie_flag_findings(root.headers or {}))
        return ModuleResult(
            findings=findings,
            graph_mutations=nodes + edges,
            raw=root,
        )


default_registry.register(FingerprintModule())
