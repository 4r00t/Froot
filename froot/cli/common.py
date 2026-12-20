"""Composition-root plumbing shared by every domain's CLI wiring.

This is the one place AD's `froot/domains/ad/cli` and web's
`froot/domains/web/cli` both import from, so neither has to import the
other (or `froot/cli/main.py`) to get the generic bits: the process-wide
CLI state, the engagement/scope/engine bootstrapping, the `all`/`-all`
alias handling, and the outcome echoing. Everything here is domain-agnostic
— it knows about Modules, the Engine, and the registry, never about LDAP,
HTTP, or any specific auth scheme.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

import click

from froot.audit.logger import AuditBus
from froot.core.engine import Engine
from froot.core.registry import ModuleRegistry, default_registry
from froot.core.scope import EngagementConfig, ScopeGuard
from froot.model.graph import GraphStore
from froot.store.credentials import CredentialStore

CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}


@dataclass
class CliState:
    registry: ModuleRegistry
    engagement: Optional[EngagementConfig]
    scope: Optional[ScopeGuard]
    store: CredentialStore
    graph: GraphStore
    audit: AuditBus
    operator: str


class AliasGroup(click.Group):
    """Supports `all`, `-all`, and `--all` interchangeably (DESIGN.md §5.1).

    `-all`/`--all` would otherwise never reach command resolution at all:
    click's own option parser treats a leading single-dash token as a
    (possibly clustered) short option and raises "No such option" before
    `get_command` is ever consulted. `parse_args` rewrites the action token
    to `all` before click's normal parsing runs; `get_command` is a second,
    belt-and-suspenders normalization for any other dash-prefixed spelling.
    """

    def parse_args(self, ctx, args):
        if args and args[0] in ("-all", "--all"):
            args = ["all", *args[1:]]
        return super().parse_args(ctx, args)

    def get_command(self, ctx, cmd_name):
        normalized = cmd_name.lstrip("-") or cmd_name
        rv = click.Group.get_command(self, ctx, normalized)
        if rv is not None:
            return rv
        return click.Group.get_command(self, ctx, cmd_name)


def target_option(fn):
    """`-i/--ip` or `--hostname` in place of a bare positional target
    argument — explicit about what's being passed instead of silently
    accepting whatever string shows up first. `-H` stays reserved for
    `--hash` (auth_flags.py), hence the long-only `--hostname`."""
    fn = click.option("-i", "--ip", "target_ip", default=None, help="target IP address")(fn)
    fn = click.option("--hostname", "target_hostname", default=None, help="target hostname")(fn)
    return fn


def resolve_target(target_ip: Optional[str], target_hostname: Optional[str]) -> str:
    if target_ip and target_hostname:
        raise click.ClickException("pass either -i/--ip or --hostname, not both")
    target = target_ip or target_hostname
    if not target:
        raise click.ClickException("target required: pass -i/--ip <address> or --hostname <name>")
    return target


def interactive_confirm(module, targets) -> bool:
    # No interactive prompt by design, per explicit instruction: STATE_CHANGING/
    # DESTRUCTIVE modules execute immediately. Still echoes a notice (and the
    # engine still writes a normal audit record either way) so the operator
    # has a visible trail of what ran, even though nothing blocks on it.
    click.echo(
        f"\n[!] '{module.id}' is {module.impact.value} and will affect: {', '.join(targets)} — proceeding",
        err=True,
    )
    return True


def echo_outcomes(outcomes) -> None:
    for outcome in outcomes:
        if outcome.error:
            click.secho(f"[x] {outcome.module_id} @ {outcome.target}: {outcome.error}", fg="red")
            continue
        for finding in outcome.result.findings:
            click.echo(f"  - {finding.summary}")


def build_state(
    engagement_path: Optional[str],
    graph_db: str,
    audit_log: str,
    operator: str,
    *,
    discover_packages: Iterable[str] = (),
) -> CliState:
    """`discover_packages` is every domain's module package
    (e.g. `("froot.domains.ad.modules", "froot.domains.web.modules")`) —
    the composition root (`froot/cli/main.py`) passes the full list once,
    so this stays the single place the shared registry gets populated."""
    for package in discover_packages:
        default_registry.discover(package)
    engagement = EngagementConfig.load(engagement_path) if engagement_path else None
    scope = ScopeGuard(engagement) if engagement else None
    return CliState(
        registry=default_registry,
        engagement=engagement,
        scope=scope,
        store=CredentialStore(),
        graph=GraphStore(graph_db),
        audit=AuditBus(audit_log, echo=True),
        operator=operator,
    )


def require_scope(state: CliState) -> ScopeGuard:
    if not state.scope:
        raise click.ClickException(
            "no engagement config loaded — pass -e/--engagement <file> (see "
            "config/engagement.example.yaml). Froot refuses network actions without one."
        )
    return state.scope


def make_engine(state: CliState) -> Engine:
    scope = require_scope(state)
    return Engine(
        registry=state.registry, scope=scope, store=state.store, graph=state.graph,
        audit=state.audit, engagement_id=state.engagement.engagement_id, operator=state.operator,
    )


def ensure_state_dir() -> None:
    Path(".froot").mkdir(exist_ok=True)


def default_operator(operator: Optional[str]) -> str:
    return operator or os.environ.get("USER", "unknown")


def fail(message: str) -> None:
    click.secho(message, fg="red", err=True)
    sys.exit(1)
