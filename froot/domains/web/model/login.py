"""Shared login helpers for web authentication-testing modules.

Kept domain-generic (no module metadata here) so both
`web.access.login-bruteforce` and later credential modules can share the
same lockout cap, candidate parsing, and success/failure heuristics.
"""
from __future__ import annotations

from typing import Any, Optional

DEFAULT_FAILURE_MARKERS = (
    "invalid password",
    "invalid credentials",
    "incorrect",
    "login failed",
    "authentication failed",
    "bad credentials",
)


def parse_candidates(raw: Any) -> list[str]:
    """Split a comma-separated candidate list, trimming blanks/empties."""
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = raw.split(",")
    else:
        parts = []
        for item in raw:
            parts.extend(str(item).split(","))
    return [item.strip() for item in parts if item.strip()]


def attempt_limit(ctx: Any, threshold: int = 5) -> Optional[int]:
    """Per-username attempt cap derived from the engagement lockout guard.

    Mirrors the engagement config's `lockout_guard` controls: when absent we
    conservatively assume the guard is enabled with a margin of 2. `None`
    means the guard is explicitly disabled, so no cap is applied.
    """
    scope = getattr(ctx, "scope", None)
    config = getattr(scope, "config", None) if scope is not None else None
    if config is None:
        enabled = True
        margin = 2
    else:
        enabled = bool(getattr(config, "lockout_guard_enabled", True))
        margin = int(getattr(config, "lockout_threshold_margin", 2))
    if not enabled:
        return None
    return max(1, int(threshold) - margin)


def is_login_success(resp: Any, failure_marker: Optional[str] = None) -> bool:
    """Decide whether a login response looks successful.

    A supplied `failure_marker` overrides the status-code heuristic entirely:
    the login succeeded when the marker is absent from the response body.
    Otherwise: 3xx responses are treated as success (a redirect away from
    the login form), 2xx responses succeed unless the body mentions one of
    the default failure markers, and everything else is failure.
    """
    text = (getattr(resp, "text", "") or "").lower()
    if failure_marker:
        return failure_marker.lower() not in text

    status = resp.status_code
    if 300 <= status < 400:
        return True
    if 200 <= status < 300:
        return not any(marker in text for marker in DEFAULT_FAILURE_MARKERS)
    return False
