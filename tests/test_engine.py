import datetime as dt
from pathlib import Path

import yaml

from froot.audit.logger import AuditBus
from froot.core.engine import Engine
from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import ModuleRegistry
from froot.core.scope import EngagementConfig, ScopeGuard
from froot.model.graph import GraphStore
from froot.domains.ad.proto.auth import AuthContext
from froot.store.credentials import CredentialStore


class _RecordingDestructiveModule(Module):
    """DESTRUCTIVE module whose dry_run() records every target it was
    actually invoked for, so the test can prove out-of-scope targets never
    reach it."""

    id = "dominance.dummy.destructive"
    phase = Phase.DOMINANCE
    impact = Impact.DESTRUCTIVE

    def __init__(self):
        super().__init__()
        self.dry_run_targets: list[str] = []
        self.run_targets: list[str] = []

    def run(self, ctx: ModuleContext) -> ModuleResult:
        self.run_targets.append(ctx.require_target())
        return ModuleResult(findings=[Finding(summary="did the destructive thing")])

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        self.dry_run_targets.append(ctx.require_target())
        return ModuleResult(findings=[Finding(summary="would do the destructive thing")])


def _engagement(tmp_path: Path) -> EngagementConfig:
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
        "scope": {"allow": {"hosts": ["in-scope.lab.local"]}, "deny": []},
        "controls": {"require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"], "dry_run_default": True,
                      "lockout_guard": {"enabled": True, "threshold_margin": 2}},
    }
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return EngagementConfig.load(path)


def _engine(tmp_path: Path) -> Engine:
    cfg = _engagement(tmp_path)
    return Engine(
        registry=ModuleRegistry(), scope=ScopeGuard(cfg), store=CredentialStore(),
        graph=GraphStore(":memory:"), audit=AuditBus(None, echo=False),
        engagement_id=cfg.engagement_id, operator="tester",
    )


def _auth() -> AuthContext:
    return AuthContext(username="svc", domain="lab.local", password="x")


def test_out_of_scope_target_never_reaches_dry_run_preview(tmp_path):
    engine = _engine(tmp_path)
    module = _RecordingDestructiveModule()

    outcomes = engine.run(
        module, targets=["in-scope.lab.local", "out-of-scope.evil.com"],
        params={}, auth=_auth(), confirm=lambda m, t: True,
    )

    # the out-of-scope target must never be passed to dry_run() or run()
    assert "out-of-scope.evil.com" not in module.dry_run_targets
    assert "out-of-scope.evil.com" not in module.run_targets
    # the in-scope target proceeds normally once confirmed
    assert module.run_targets == ["in-scope.lab.local"]
    # and the out-of-scope target got its own refusal outcome
    refused = [o for o in outcomes if o.target == "out-of-scope.evil.com"]
    assert len(refused) == 1 and refused[0].error


def test_declining_confirmation_refuses_all_in_scope_targets_without_running(tmp_path):
    engine = _engine(tmp_path)
    module = _RecordingDestructiveModule()

    outcomes = engine.run(
        module, targets=["in-scope.lab.local"], params={}, auth=_auth(), confirm=lambda m, t: False,
    )

    assert module.run_targets == []
    assert all(o.error for o in outcomes)


def test_all_out_of_scope_short_circuits_before_confirm_is_even_asked(tmp_path):
    engine = _engine(tmp_path)
    module = _RecordingDestructiveModule()
    called = []

    outcomes = engine.run(
        module, targets=["out-of-scope.evil.com"], params={}, auth=_auth(),
        confirm=lambda m, t: called.append(t) or True,
    )

    assert called == []  # confirm() must not even be asked if nothing is in scope
    assert module.dry_run_targets == []
    assert len(outcomes) == 1 and outcomes[0].error
