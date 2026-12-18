"""Engagement config + scope guard (DESIGN.md §8.1 / §8.2).

Mandatory, core-enforced: the engine refuses to act without a loaded
engagement config, and every outbound action must pass `ScopeGuard.check()`
before a packet is sent. `deny` always wins over `allow`.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import yaml


def _host_of(target: str) -> str:
    """AD targets are bare hostnames/IPs ("dc01.lab.local"); web targets are
    full base URLs ("https://app.lab.local:8443/"). Scope lists are written
    in terms of hosts/domains/networks either way, so matching always
    happens on just the host part. `urlsplit` only recognizes a netloc when
    the string has a "scheme://" — a bare hostname round-trips unchanged,
    so this is a no-op for every existing AD target."""
    parsed = urlsplit(target)
    return parsed.hostname or target


class ScopeError(Exception):
    """Raised when an action is refused by the scope guard."""


@dataclass
class EngagementWindow:
    start: dt.datetime
    end: dt.datetime

    def contains(self, when: Optional[dt.datetime] = None) -> bool:
        when = when or dt.datetime.now(dt.timezone.utc)
        return self.start <= when <= self.end


@dataclass
class ScopeList:
    domains: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)

    def matches(self, target: str) -> bool:
        target_l = _host_of(target).lower().rstrip(".")
        if target_l in {h.lower().rstrip(".") for h in self.hosts}:
            return True
        if target_l in {d.lower() for d in self.domains}:
            return True
        # suffix match for "host is in this domain", e.g. dc01.lab.local in lab.local
        for d in self.domains:
            if target_l.endswith("." + d.lower()):
                return True
        try:
            addr = ipaddress.ip_address(target_l)
        except ValueError:
            return False
        for net in self.networks:
            try:
                if addr in ipaddress.ip_network(net, strict=False):
                    return True
            except ValueError:
                continue
        return False


@dataclass
class EngagementConfig:
    engagement_id: str
    authorized_by: str
    window: EngagementWindow
    operators: list[str]
    allow: ScopeList
    deny: ScopeList
    require_confirmation_for: tuple[str, ...]
    dry_run_default: bool
    lockout_guard_enabled: bool
    lockout_threshold_margin: int

    @classmethod
    def load(cls, path: str | Path) -> "EngagementConfig":
        data = yaml.safe_load(Path(path).read_text())
        eng = data["engagement"]
        scope = data.get("scope", {})
        controls = data.get("controls", {})

        def _parse_time(v) -> dt.datetime:
            if isinstance(v, dt.datetime):
                return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)
            return dt.datetime.fromisoformat(str(v)).replace(tzinfo=dt.timezone.utc)

        window = EngagementWindow(
            start=_parse_time(eng["window"]["start"]),
            end=_parse_time(eng["window"]["end"]),
        )
        allow = scope.get("allow", {}) or {}
        return cls(
            engagement_id=eng["id"],
            authorized_by=eng.get("authorized_by", ""),
            window=window,
            operators=eng.get("operators", []),
            allow=ScopeList(
                domains=allow.get("domains", []),
                networks=allow.get("networks", []),
                hosts=allow.get("hosts", []),
            ),
            deny=ScopeList(hosts=scope.get("deny", []) or []),
            require_confirmation_for=tuple(
                controls.get("require_confirmation_for", ["STATE_CHANGING", "DESTRUCTIVE"])
            ),
            dry_run_default=bool(controls.get("dry_run_default", True)),
            lockout_guard_enabled=bool(controls.get("lockout_guard", {}).get("enabled", True)),
            lockout_threshold_margin=int(
                controls.get("lockout_guard", {}).get("threshold_margin", 2)
            ),
        )


class ScopeGuard:
    """Pre-flight check run before every outbound network action. Hard
    refuses (raises ScopeError) rather than warning — see DESIGN.md §8.2."""

    def __init__(self, config: EngagementConfig) -> None:
        self.config = config

    def check(self, target: str) -> None:
        if not self.config.window.contains():
            raise ScopeError(
                f"engagement '{self.config.engagement_id}' is outside its authorized "
                f"window ({self.config.window.start} .. {self.config.window.end}); refusing action on {target}"
            )
        if self.config.deny.matches(target):
            raise ScopeError(f"target '{target}' matches an explicit deny-list entry")
        if not self.config.allow.matches(target):
            raise ScopeError(
                f"target '{target}' is not covered by the engagement allowlist "
                f"(domains={self.config.allow.domains}, networks={self.config.allow.networks}, "
                f"hosts={self.config.allow.hosts})"
            )

    def requires_confirmation(self, impact: str) -> bool:
        return impact in self.config.require_confirmation_for
