import datetime as dt
from pathlib import Path

import pytest
import yaml

from froot.core.scope import EngagementConfig, ScopeError, ScopeGuard


def _write_config(tmp_path: Path, **overrides) -> Path:
    now = dt.datetime.now(dt.timezone.utc)
    data = {
        "engagement": {
            "id": "ENG-TEST",
            "authorized_by": "unit test",
            "window": {
                "start": (now - dt.timedelta(days=1)).isoformat(),
                "end": (now + dt.timedelta(days=1)).isoformat(),
            },
            "operators": ["tester"],
        },
        "scope": {
            "allow": {"domains": ["lab.local"], "networks": ["10.10.0.0/16"], "hosts": ["dc01.lab.local"]},
            "deny": ["dc02.lab.local"],
        },
        "controls": {
            "require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"],
            "dry_run_default": True,
            "lockout_guard": {"enabled": True, "threshold_margin": 2},
        },
    }
    data.update(overrides)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_allowlisted_host_passes(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    guard.check("dc01.lab.local")  # should not raise


def test_domain_suffix_match(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    guard.check("anything.lab.local")


def test_network_match(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    guard.check("10.10.5.5")


def test_full_url_target_matches_on_host_part():
    """Web modules pass full base URLs as targets (e.g.
    "https://app.lab.local:8443/"), not bare hostnames like AD modules
    do — scope matching must still key off just the host."""
    from froot.core.scope import ScopeList

    allow = ScopeList(domains=["lab.local"], networks=["10.10.0.0/16"], hosts=["dc01.lab.local"])
    assert allow.matches("https://dc01.lab.local/login")
    assert allow.matches("https://app.lab.local:8443/")
    assert allow.matches("http://10.10.5.5/admin")
    assert not allow.matches("https://evil.example.com/")


def test_deny_always_wins(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    with pytest.raises(ScopeError):
        guard.check("dc02.lab.local")


def test_out_of_scope_host_refused(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    with pytest.raises(ScopeError):
        guard.check("evil.external.com")


def test_outside_window_refused(tmp_path):
    now = dt.datetime.now(dt.timezone.utc)
    cfg_path = _write_config(
        tmp_path,
        engagement={
            "id": "ENG-TEST",
            "authorized_by": "unit test",
            "window": {
                "start": (now - dt.timedelta(days=10)).isoformat(),
                "end": (now - dt.timedelta(days=5)).isoformat(),
            },
            "operators": ["tester"],
        },
    )
    cfg = EngagementConfig.load(cfg_path)
    guard = ScopeGuard(cfg)
    with pytest.raises(ScopeError):
        guard.check("dc01.lab.local")


def test_confirmation_required_flags(tmp_path):
    cfg = EngagementConfig.load(_write_config(tmp_path))
    guard = ScopeGuard(cfg)
    assert guard.requires_confirmation("DESTRUCTIVE")
    assert guard.requires_confirmation("STATE_CHANGING")
    assert not guard.requires_confirmation("READ_ONLY")
