"""web.cred.default-creds — test common default credentials for detected tech.

Mirrors: CMSmap / custom default-credential checks. STATE_CHANGING: each
attempt POSTs credentials to a technology login form, so the module respects
the engagement lockout guard by capping attempts per username and stops
trying more credentials for a profile once a login succeeds.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.web.model.graph_kinds import WebEdgeKind, WebNodeKind
from froot.domains.web.model.login import attempt_limit, is_login_success
from froot.domains.web.model.nodes import webapp_id
from froot.domains.web.proto.http_client import HttpClient, HttpError
from froot.model.graph import Edge, Node
from froot.store.credentials import Credential, CredKind


@dataclass(frozen=True)
class DefaultCredProfile:
    """Login endpoint details and default credential pairs for one product."""

    technology: str
    login_path: str
    username_field: str
    password_field: str
    credentials: tuple[tuple[str, str], ...]


DEFAULT_CRED_PROFILES: tuple[DefaultCredProfile, ...] = (
    DefaultCredProfile(
        technology="WordPress",
        login_path="/wp-login.php",
        username_field="log",
        password_field="pwd",
        credentials=(
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", "admin123"),
            ("admin", "wordpress"),
        ),
    ),
    DefaultCredProfile(
        technology="Joomla",
        login_path="/administrator/index.php",
        username_field="username",
        password_field="passwd",
        credentials=(
            ("admin", "admin"),
            ("admin", "password"),
        ),
    ),
    DefaultCredProfile(
        technology="Drupal",
        login_path="/user/login",
        username_field="name",
        password_field="pass",
        credentials=(
            ("admin", "admin"),
            ("admin", "drupal"),
        ),
    ),
    DefaultCredProfile(
        technology="Jenkins",
        login_path="/j_spring_security_check",
        username_field="j_username",
        password_field="j_password",
        credentials=(
            ("admin", "admin"),
            ("admin", "jenkins"),
        ),
    ),
)


def matching_profiles(tech_names: Iterable[str]) -> list[DefaultCredProfile]:
    """Return default-cred profiles whose technology matches a detected name.

    Matching is a case-insensitive substring check, so a detected node named
    ``"WordPress 6.4"`` matches the ``WordPress`` profile. Each profile is
    returned at most once, in ``DEFAULT_CRED_PROFILES`` order.
    """
    names = [str(name).lower() for name in tech_names if name]
    matched: list[DefaultCredProfile] = []
    for profile in DEFAULT_CRED_PROFILES:
        needle = profile.technology.lower()
        if any(needle in name for name in names):
            matched.append(profile)
    return matched


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


class DefaultCredsModule(Module):
    id = "web.cred.default-creds"
    phase = Phase.CREDACCESS
    impact = Impact.STATE_CHANGING
    attack_ids = ("T1078.004",)
    summary = "Test common default credential pairs against fingerprinted technologies"
    mirrors = "CMSmap / default credential checks"
    options = (
        (
            ("--login-path",),
            {
                "default": None,
                "help": "override the login form path for every matched profile",
            },
        ),
        (
            ("--lockout-threshold",),
            {
                "default": 5,
                "type": int,
                "show_default": True,
                "help": "account lockout threshold used to compute the per-username cap",
            },
        ),
        (
            ("--failure-marker",),
            {
                "default": None,
                "help": "response text that marks a failed login (overrides status heuristics)",
            },
        ),
    )

    def _threshold(self, ctx: ModuleContext) -> int:
        params = ctx.params or {}
        threshold = params.get("lockout_threshold")
        return 5 if threshold is None else int(threshold)

    def _detected_technologies(self, ctx: ModuleContext) -> list[str]:
        base_url = ctx.require_target()
        app_id = webapp_id(base_url)
        seen: set[str] = set()
        names: list[str] = []
        for edge in ctx.graph.edges_from(app_id):
            if edge.kind != WebEdgeKind.USES_TECH:
                continue
            node = ctx.graph.get_node(edge.target)
            if node is None or not node.name:
                continue
            key = node.name.lower()
            if key in seen:
                continue
            seen.add(key)
            names.append(node.name)
        return names

    def _matched_profiles(
        self, ctx: ModuleContext
    ) -> tuple[list[str], list[DefaultCredProfile]]:
        technologies = self._detected_technologies(ctx)
        return technologies, matching_profiles(technologies)

    def _planned_attempts(
        self, ctx: ModuleContext
    ) -> list[tuple[DefaultCredProfile, str, str, str]]:
        _, profiles = self._matched_profiles(ctx)
        params = ctx.params or {}
        override_path = params.get("login_path") or None
        limit = attempt_limit(ctx, threshold=self._threshold(ctx))

        planned: list[tuple[DefaultCredProfile, str, str, str]] = []
        used_per_target: dict[tuple[str, str], int] = {}
        seen: set[tuple[str, str, str, str]] = set()
        for profile in profiles:
            path = override_path or profile.login_path
            for username, password in profile.credentials:
                target = (path, username)
                if limit is not None and used_per_target.get(target, 0) >= limit:
                    continue
                key = (profile.technology.lower(), username, password, path)
                if key in seen:
                    continue
                seen.add(key)
                used_per_target[target] = used_per_target.get(target, 0) + 1
                planned.append((profile, username, password, path))
        return planned

    def _guidance_result(
        self, ctx: ModuleContext, technologies: list[str], profiles: list[DefaultCredProfile]
    ) -> ModuleResult:
        limit = attempt_limit(ctx, threshold=self._threshold(ctx))
        summary = (
            "No default-credential profiles matched detected technologies; "
            "run `web.recon.fingerprint` first to identify technologies "
            "(no requests were sent)"
        )
        data: dict[str, Any] = {
            "detected_technologies": list(technologies),
            "profiles": [p.technology for p in profiles],
            "paths": [],
            "attempt_count": 0,
            "cap": limit,
            "requests_sent": 0,
        }
        return ModuleResult(
            findings=[Finding(summary=summary, severity="info", data=dict(data))],
            graph_mutations=[],
            raw=dict(data),
        )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        params = ctx.params or {}
        failure_marker = params.get("failure_marker") or None
        base_url = ctx.require_target()

        technologies, profiles = self._matched_profiles(ctx)
        if not profiles:
            return self._guidance_result(ctx, technologies, profiles)

        attempts = self._planned_attempts(ctx)
        app_id = webapp_id(base_url)
        findings: list[Finding] = []
        nodes: list[Any] = []
        edges: list[Edge] = []
        attempted = 0
        succeeded_profiles: set[str] = set()
        succeeded_usernames: set[str] = set()

        client = HttpClient(ctx.auth).connect()
        try:
            for profile, username, password, path in attempts:
                if profile.technology in succeeded_profiles:
                    continue
                try:
                    resp = client.request(
                        "POST",
                        path,
                        data={
                            profile.username_field: username,
                            profile.password_field: password,
                        },
                        follow_redirects=False,
                    )
                except HttpError:
                    continue
                attempted += 1
                if not is_login_success(resp, failure_marker=failure_marker):
                    continue

                succeeded_profiles.add(profile.technology)
                succeeded_usernames.add(username)
                findings.append(
                    Finding(
                        summary=(
                            f"Default credentials work for {profile.technology}: "
                            f"'{username}' at {path} ({resp.status_code})"
                        ),
                        severity="high",
                        data={
                            "technology": profile.technology,
                            "username": username,
                            "password": password,
                            "login_path": path,
                            "status_code": resp.status_code,
                        },
                    )
                )
                if ctx.store is not None:
                    ctx.store.add_credential(
                        Credential(
                            principal=username,
                            domain=base_url,
                            kind=CredKind.PASSWORD,
                            secret=password,
                            source_module=self.id,
                        )
                    )

                vuln = Node(
                    id=(
                        f"{app_id}:vuln:default-credentials:"
                        f"{_slugify(profile.technology)}"
                    ),
                    kind=WebNodeKind.VULNERABILITY,
                    name=f"Default credentials: {profile.technology}",
                    properties={
                        "technology": profile.technology,
                        "login_path": path,
                        "username": username,
                        "status_code": resp.status_code,
                    },
                )
                ctx.graph.upsert_node(vuln)
                nodes.append(vuln)
                edge = Edge(
                    source=app_id,
                    target=vuln.id,
                    kind=WebEdgeKind.VULNERABLE_TO,
                    source_module=self.id,
                )
                ctx.graph.upsert_edge(edge)
                edges.append(edge)
        finally:
            client.close()

        raw = {
            "detected_technologies": technologies,
            "profiles": [p.technology for p in profiles],
            "attempted": attempted,
            "successes": len(succeeded_profiles),
            "succeeded_usernames": sorted(succeeded_usernames),
        }
        return ModuleResult(
            findings=findings,
            graph_mutations=nodes + edges,
            raw=raw,
        )

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        technologies, profiles = self._matched_profiles(ctx)
        if not profiles:
            return self._guidance_result(ctx, technologies, profiles)

        attempts = self._planned_attempts(ctx)
        limit = attempt_limit(ctx, threshold=self._threshold(ctx))
        profile_names = [p.technology for p in profiles]
        paths = sorted({path for _, _, _, path in attempts})
        cap_text = "unlimited" if limit is None else str(limit)
        summary = (
            f"would probe {len(profiles)} default-credential profile(s) "
            f"({', '.join(profile_names)}) across {len(attempts)} attempt(s) "
            f"at {', '.join(paths) or 'no paths'} "
            f"(cap per username: {cap_text}; no requests were sent)"
        )
        data: dict[str, Any] = {
            "detected_technologies": technologies,
            "profiles": profile_names,
            "paths": paths,
            "attempt_count": len(attempts),
            "cap": limit,
            "requests_sent": 0,
        }
        return ModuleResult(
            findings=[Finding(summary=summary, severity="info", data=dict(data))],
            graph_mutations=[],
            raw=dict(data),
        )


default_registry.register(DefaultCredsModule())
