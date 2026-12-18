"""Web domain CLI wiring — the web counterpart to
froot.domains.ad.cli.commands, following the exact same pattern (so the
grammar stays consistent) but under its own `froot web <phase> <action>`
namespace rather than AD's top-level `froot <phase> <action>` groups —
`enum`/`recon`/`access`/... already mean "the AD phase group" on this CLI,
so web modules live one level down instead of colliding with them.

This file is intentionally a skeleton: it wires the machinery (phase
groups, leaf commands, `all`) exactly like AD's, so the moment a Module
subclass is added under froot/domains/web/modules/<phase>/, it is
auto-discovered and gets a CLI command for free — no change needed here.
Add new web-specific utility groups (the web equivalent of AD's `ldap`/
`acl`/`adcs`) the same way AD's `register()` adds them: build the
click.Group, then `cli.add_command(...)` it from `register()` below.
"""
from __future__ import annotations

import sys

import click

from froot.cli.common import CliState, CONTEXT_SETTINGS, AliasGroup, echo_outcomes, interactive_confirm, make_engine
from froot.core.module import Phase
from froot.core.registry import default_registry
from froot.domains.web.cli.auth_flags import build_web_auth, web_auth_options
from froot.domains.web.proto.auth import WebAuthError

MODULE_PACKAGE = "froot.domains.web.modules"

# Every attack-lifecycle phase a web module might live in. Trimmed to what a
# web engagement actually uses (no lateral/dominance/privesc yet) — extend
# this list the moment a web module needs one of those phases.
MODULE_PHASES = [Phase.RECON, Phase.ENUM, Phase.ACCESS, Phase.CREDACCESS]


def _make_leaf_command(module) -> click.Command:
    @click.argument("base_url")
    @web_auth_options
    @click.option("--dry-run", is_flag=True, default=False, help="preview the action without executing it")
    @click.pass_context
    def _cmd(ctx, base_url, username, password, session_cookie, bearer_token, api_key, anonymous,
              insecure, proxy, dry_run, **module_params):
        state: CliState = ctx.obj
        engine = make_engine(state)
        try:
            auth = build_web_auth(
                base_url=base_url, username=username, password=password, session_cookie=session_cookie,
                bearer_token=bearer_token, api_key=api_key, anonymous=anonymous,
                insecure=insecure, proxy=proxy,
            )
        except WebAuthError as exc:
            raise click.ClickException(str(exc))
        auth.register_with_store(state.store, source_module=module.id)

        outcomes = engine.run(
            module, targets=[base_url], params=module_params, auth=auth,
            dry_run=dry_run, confirm=interactive_confirm,
        )
        echo_outcomes(outcomes)
        if any(o.error for o in outcomes):
            sys.exit(1)

    for names, kwargs in module.options:
        _cmd = click.option(*names, **kwargs)(_cmd)

    _cmd.__doc__ = module.help_text()
    # Convention: web module ids are "web.<phase>.<name>" (e.g.
    # "web.enum.endpoints"), unlike AD's "<phase>.<name>" — the "web."
    # prefix is what _build_phase_group below uses to tell a web module
    # apart from an AD module that happens to share the same Phase, since
    # both are registered into the same process-wide `default_registry`.
    leaf_name = module.id.split(".", 2)[-1].replace(".", "-")
    return click.command(name=leaf_name, help=module.help_text())(_cmd)


def _build_phase_group(phase: Phase) -> click.Group:
    @click.group(cls=AliasGroup, name=phase.value, context_settings=CONTEXT_SETTINGS)
    def _group():
        pass

    for module in default_registry.by_phase(phase):
        if module.id.startswith("web."):
            _group.add_command(_make_leaf_command(module))
    return _group


def register(cli: click.Group) -> None:
    """Attach the `web` group (and, inside it, every web phase sub-group) to
    the root `cli`. Called once from `froot/cli/main.py`, mirroring AD's
    `froot.domains.ad.cli.register()`. Assumes
    `default_registry.discover(MODULE_PACKAGE)` already ran."""

    @click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
    def web():
        """froot web <phase> <action> — web application testing modules
        (owned by the web domain, see froot/domains/web/)."""

    any_registered = False
    for phase in MODULE_PHASES:
        group = _build_phase_group(phase)
        if group.commands:
            any_registered = True
        web.add_command(group)

    if not any_registered:
        @web.command("status")
        def _status():
            """No web modules registered yet — add Module subclasses under
            froot/domains/web/modules/<phase>/ to populate this group."""
            click.echo("web domain: no modules registered yet")

    cli.add_command(web)
