"""Module interface — the plugin contract every technique implements.

Design reference: DESIGN.md §2.2 "Module system". Every module declares its
phase, ATT&CK mapping, impact tier, and the inputs it needs / entities it
produces. The engine (registry.py, engine.py) uses this metadata to order
execution, gate destructive actions, and auto-generate `--help` text
(DESIGN.md §5.2) — so documentation can never drift from behavior.
"""
from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional


class Phase(str, enum.Enum):
    """Attack-lifecycle phase (DESIGN.md §3)."""

    RECON = "recon"
    ENUM = "enum"
    ACCESS = "access"
    CREDACCESS = "cred"
    LATERAL = "lateral"
    PRIVESC = "privesc"
    DOMINANCE = "dominance"
    UTIL = "util"  # ldap / smb / adcs / acl / graph — protocol & analysis utilities


class Impact(str, enum.Enum):
    """Safety tier. Drives `all` sweep eligibility and confirmation gating
    (DESIGN.md §8.2)."""

    READ_ONLY = "READ_ONLY"
    STATE_CHANGING = "STATE_CHANGING"
    DESTRUCTIVE = "DESTRUCTIVE"


class Capability(str, enum.Enum):
    """Named capabilities modules can `require` or `produce`. Kept as a small
    open vocabulary rather than an enum of every possible value — modules may
    also declare free-text capability strings."""

    LDAP_REACHABLE = "LDAP_REACHABLE"
    SMB_REACHABLE = "SMB_REACHABLE"
    VALID_CREDENTIAL = "VALID_CREDENTIAL"
    DOMAIN_ENUMERATED = "DOMAIN_ENUMERATED"
    GRAPH_POPULATED = "GRAPH_POPULATED"


@dataclass
class Finding:
    """A single human-reportable result emitted by a module run. Distinct
    from graph mutations: a Finding is *reported*, a graph mutation is
    *structural*. A module typically emits both."""

    summary: str
    data: dict = field(default_factory=dict)
    severity: Optional[str] = None  # e.g. "info" | "low" | "medium" | "high" | "critical"


@dataclass
class ModuleResult:
    """Return value of Module.run()."""

    findings: list[Finding] = field(default_factory=list)
    graph_mutations: list[Any] = field(default_factory=list)  # model.graph.Mutation
    raw: Any = None


class ModuleContext:
    """Everything a module's run()/dry_run() receives: resolved auth, the
    shared services, and operator-supplied parameters. Modules never reach
    into global state directly — everything comes through this context,
    which is how the engine enforces the scope guard and audit logging
    around every module invocation."""

    def __init__(
        self,
        *,
        targets: list[str],
        params: dict,
        auth,  # proto.auth.AuthContext
        store,  # store.credentials.CredentialStore
        graph,  # model.graph.GraphStore
        audit,  # audit.logger.AuditBus
        scope,  # core.scope.ScopeGuard
        engagement_id: str,
        operator: str,
    ) -> None:
        self.targets = targets
        self.params = params
        self.auth = auth
        self.store = store
        self.graph = graph
        self.audit = audit
        self.scope = scope
        self.engagement_id = engagement_id
        self.operator = operator

    def require_target(self) -> str:
        if not self.targets:
            raise ValueError("this module requires at least one target")
        return self.targets[0]


class Module(abc.ABC):
    """Base class for every Froot module.

    Subclasses set the class-level metadata (`id`, `phase`, `attack_ids`,
    `impact`, `mirrors`, `requires`, `produces`) and implement `run()`.
    `dry_run()` has a sane default for READ_ONLY modules (it just says so);
    STATE_CHANGING/DESTRUCTIVE modules MUST override it (enforced by the
    registry at import time — see registry.validate()).
    """

    id: str = ""
    phase: Phase = Phase.UTIL
    attack_ids: tuple[str, ...] = ()
    impact: Impact = Impact.READ_ONLY
    mirrors: str = ""  # reference tool this module's capability maps to (DESIGN.md §4)
    summary: str = ""
    requires: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()

    # Click-style option specs consumed by cli/main.py to build per-module
    # help text and argument parsing without duplicating flag definitions.
    # Each entry: (flag_names: tuple[str, ...], kwargs: dict)
    options: tuple[tuple[tuple[str, ...], dict], ...] = ()

    def __init__(self) -> None:
        if not self.id:
            raise ValueError(f"{type(self).__name__} must set a non-empty `id`")

    @abc.abstractmethod
    def run(self, ctx: ModuleContext) -> ModuleResult:
        """Execute the technique. Must only touch the network/filesystem via
        ctx.auth-derived clients so the audit bus and scope guard see every
        action."""

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        """Describe what run() would do, without doing it. Mandatory,
        meaningful override required for STATE_CHANGING/DESTRUCTIVE modules."""
        if self.impact is not Impact.READ_ONLY:
            raise NotImplementedError(
                f"module '{self.id}' is {self.impact.value} and must implement a real dry_run()"
            )
        return ModuleResult(
            findings=[
                Finding(
                    summary=f"{self.id} is read-only; dry_run has no distinct effect to preview."
                )
            ]
        )

    def help_text(self) -> str:
        """Render the per-module help menu described in DESIGN.md §5.2."""
        lines = [
            f"froot {self.phase.value} {self.id.split('.')[-1]} — {self.summary or self.id}",
            "",
            f"  IMPACT      {self.impact.value:<16} ATT&CK  {', '.join(self.attack_ids) or '-':<16} "
            f"MIRRORS  {self.mirrors or '-'}",
        ]
        if self.requires:
            lines.append(f"  REQUIRES    {', '.join(self.requires)}")
        if self.produces:
            lines.append(f"  PRODUCES    {', '.join(self.produces)}")
        # Module-specific flags are rendered by click's own "Options:" block
        # on the CLI (it owns self.options too — see cli/main.py
        # _make_leaf_command), so they are not repeated here.
        return "\n".join(lines)

    def satisfied_by(self, available: Iterable[str]) -> bool:
        available = set(available)
        return set(self.requires).issubset(available)
