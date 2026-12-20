"""Orchestration engine (DESIGN.md §2.2 "Orchestration Engine").

Every module invocation — single module or a `froot <group> all` sweep —
goes through `Engine.run()`, which is the one place that:
  1. checks the target against the ScopeGuard (§8.2, deny always wins),
  2. gates STATE_CHANGING/DESTRUCTIVE modules behind confirmation (§8.2/8.4),
  3. executes the module,
  4. writes exactly one AuditRecord per (module, target) pair (§8.3).

Modules themselves never see the scope guard or audit bus directly except
through the ModuleContext the engine builds for them.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Callable, Optional

from froot.audit.logger import AuditBus
from froot.core.module import Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import ModuleRegistry
from froot.core.scope import ScopeError, ScopeGuard
from froot.model.graph import GraphStore
from froot.store.credentials import CredentialStore

# The engine never constructs or inspects an auth object — it only threads
# whatever the caller gives it through to ModuleContext (same duck-typing
# convention as ModuleContext.auth itself). This is what lets the same
# Engine run both AD modules (passed a froot.domains.ad.proto.auth.AuthContext)
# and web modules (passed a froot.domains.web.proto.auth.WebAuthContext)
# without core importing either domain.
AuthLike = Any


class EngineError(Exception):
    pass


@dataclass
class RunOutcome:
    module_id: str
    target: str
    result: Optional[ModuleResult]
    error: Optional[str] = None


class Engine:
    def __init__(
        self,
        *,
        registry: ModuleRegistry,
        scope: ScopeGuard,
        store: CredentialStore,
        graph: GraphStore,
        audit: AuditBus,
        engagement_id: str,
        operator: str,
    ) -> None:
        self.registry = registry
        self.scope = scope
        self.store = store
        self.graph = graph
        self.audit = audit
        self.engagement_id = engagement_id
        self.operator = operator

    def run(
        self,
        module: Module,
        *,
        targets: list[str],
        params: dict,
        auth: AuthLike,
        dry_run: bool = False,
        confirm: Optional[Callable[[Module, list[str]], bool]] = None,
    ) -> list[RunOutcome]:
        """Run one module against one or more targets. `confirm` is a
        caller-supplied callback invoked when the module's impact requires
        confirmation (DESIGN.md §8.2) — the CLI wires this to an interactive
        prompt showing the dry_run summary first.

        Every target is scope-checked up front, before anything else runs —
        including the confirmation-gate's own dry_run() preview. An earlier
        version checked scope only in the final execution loop, so a
        STATE_CHANGING/DESTRUCTIVE module's dry_run() preview (which the
        design explicitly allows to probe safely, per Module.dry_run's
        docstring) ran against out-of-scope targets with no scope
        enforcement at all. Out-of-scope targets are now filtered out (with
        their own audit record) before any preview or execution happens."""
        outcomes: list[RunOutcome] = []
        in_scope_targets: list[str] = []
        for target in targets:
            try:
                self.scope.check(target)
                in_scope_targets.append(target)
            except ScopeError as exc:
                self.audit.record(
                    operator=self.operator,
                    engagement_id=self.engagement_id,
                    module_id=module.id,
                    attack_ids=module.attack_ids,
                    target=target,
                    params=params,
                    scope_verdict=f"refused:{exc}",
                    impact=module.impact.value,
                    result="refused:out-of-scope",
                    correlation_id=str(uuid.uuid4()),
                )
                outcomes.append(RunOutcome(module.id, target, None, error=str(exc)))

        if not in_scope_targets:
            return outcomes

        needs_confirmation = self.scope.requires_confirmation(module.impact.value)
        if needs_confirmation and not dry_run:
            # A target whose dry_run() preview itself raises (e.g. a
            # module's own _resolve_dn()/_resolve() validating its
            # --principal/--group/--member params) used to crash the whole
            # command with a raw traceback instead of the same clean
            # "[x] module @ target: <message>" every other failure gets —
            # this was never wrapped in the main loop's try/except below
            # because it runs before that loop. Found live testing
            # access.set-password with an unresolvable --principal.
            previewed_targets = []
            for t in in_scope_targets:
                try:
                    self._dry_run_one(module, t, params, auth)
                except Exception as exc:  # noqa: BLE001 - surfaced to operator, not swallowed
                    self.audit.record(
                        operator=self.operator, engagement_id=self.engagement_id, module_id=module.id,
                        attack_ids=module.attack_ids, target=t, params=params, scope_verdict="allowed",
                        impact=module.impact.value, result=f"error:{exc}", correlation_id=str(uuid.uuid4()),
                    )
                    outcomes.append(RunOutcome(module.id, t, None, error=str(exc)))
                else:
                    previewed_targets.append(t)
            in_scope_targets = previewed_targets
            if not in_scope_targets:
                return outcomes

            approved = confirm(module, in_scope_targets) if confirm else False
            if not approved:
                for t in in_scope_targets:
                    self.audit.record(
                        operator=self.operator,
                        engagement_id=self.engagement_id,
                        module_id=module.id,
                        attack_ids=module.attack_ids,
                        target=t,
                        params=params,
                        scope_verdict="not-confirmed",
                        impact=module.impact.value,
                        result="refused:operator-did-not-confirm",
                        correlation_id=str(uuid.uuid4()),
                    )
                    outcomes.append(RunOutcome(module.id, t, None, error="refused: not confirmed by operator"))
                return outcomes

        for target in in_scope_targets:
            correlation_id = str(uuid.uuid4())
            ctx = ModuleContext(
                targets=[target],
                params=params,
                auth=auth,
                store=self.store,
                graph=self.graph,
                audit=self.audit,
                scope=self.scope,
                engagement_id=self.engagement_id,
                operator=self.operator,
            )
            try:
                if dry_run:
                    result = module.dry_run(ctx)
                    outcome_label = "dry-run"
                else:
                    result = module.run(ctx)
                    outcome_label = "ok"
                self.audit.record(
                    operator=self.operator,
                    engagement_id=self.engagement_id,
                    module_id=module.id,
                    attack_ids=module.attack_ids,
                    target=target,
                    params=params,
                    scope_verdict="allowed",
                    impact=module.impact.value,
                    result=outcome_label,
                    correlation_id=correlation_id,
                )
                outcomes.append(RunOutcome(module.id, target, result))
            except Exception as exc:  # noqa: BLE001 - surfaced to operator, not swallowed
                self.audit.record(
                    operator=self.operator,
                    engagement_id=self.engagement_id,
                    module_id=module.id,
                    attack_ids=module.attack_ids,
                    target=target,
                    params=params,
                    scope_verdict="allowed",
                    impact=module.impact.value,
                    result=f"error:{exc}",
                    correlation_id=correlation_id,
                )
                outcomes.append(RunOutcome(module.id, target, None, error=str(exc)))

        return outcomes

    def _dry_run_one(self, module: Module, target: str, params: dict, auth: AuthLike) -> ModuleResult:
        """Build one dry_run() preview for an already scope-checked target —
        callers must filter targets through ScopeGuard before calling this.
        Deliberately not wrapped in try/except here: `run()`'s caller does
        that per-target so a bad preview becomes a normal error outcome
        instead of aborting every other target's confirmation."""
        ctx = ModuleContext(
            targets=[target], params=params, auth=auth, store=self.store, graph=self.graph,
            audit=self.audit, scope=self.scope, engagement_id=self.engagement_id, operator=self.operator,
        )
        return module.dry_run(ctx)

    def run_group_all(
        self,
        phase: Phase,
        *,
        targets: list[str],
        params: dict,
        auth: AuthLike,
        available_capabilities: Optional[list[str]] = None,
    ) -> dict[str, list[RunOutcome]]:
        """Implements `froot <group> all` / `-all` / `--all` (DESIGN.md §5.1):
        run every READ_ONLY module in `phase` whose requirements are met."""
        caps = available_capabilities or []
        runnable = self.registry.resolve_runnable(phase, caps)
        results: dict[str, list[RunOutcome]] = {}
        for module in runnable:
            results[module.id] = self.run(module, targets=targets, params=params, auth=auth)
        return results
