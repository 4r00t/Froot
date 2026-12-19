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

from froot.cli.common import (
    CliState,
    CONTEXT_SETTINGS,
    AliasGroup,
    echo_outcomes,
    interactive_confirm,
    make_engine,
    require_scope,
)
from froot.core.module import Impact, Phase
from froot.core.registry import default_registry
from froot.core.scope import ScopeError
from froot.domains.web.cli.auth_flags import build_web_auth, web_auth_options
from froot.domains.web.proto.auth import WebAuthError
from froot.domains.web.proto.http_client import HttpClient, HttpError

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


def _make_all_command(phase: Phase) -> click.Command:
    @click.argument("base_url")
    @web_auth_options
    @click.pass_context
    def _all_cmd(ctx, base_url, username, password, session_cookie, bearer_token, api_key, anonymous,
                 insecure, proxy):
        """Run every read-only web module in this group (DESIGN.md §5.1)."""
        state: CliState = ctx.obj
        engine = make_engine(state)
        try:
            auth = build_web_auth(
                base_url=base_url, username=username, password=password,
                session_cookie=session_cookie, bearer_token=bearer_token, api_key=api_key,
                anonymous=anonymous, insecure=insecure, proxy=proxy,
            )
        except WebAuthError as exc:
            raise click.ClickException(str(exc))
        auth.register_with_store(state.store, source_module=f"web.{phase.value}.all")

        # Only web.* modules belong to this group: the process-wide registry
        # is shared with AD, whose modules live in the same attack phases.
        runnable = [
            module
            for module in state.registry.by_phase(phase)
            if module.id.startswith("web.")
            and module.impact is Impact.READ_ONLY
            and module.satisfied_by(())
        ]
        results = {
            module.id: engine.run(module, targets=[base_url], params={}, auth=auth)
            for module in runnable
        }
        if not results:
            click.echo(f"(no read-only modules registered yet for group '{phase.value}')")
        for module_id, outcomes in results.items():
            click.echo(f"\n== {module_id} ==")
            echo_outcomes(outcomes)

    return click.command(name="all")(_all_cmd)


def _build_phase_group(phase: Phase) -> click.Group:
    @click.group(cls=AliasGroup, name=phase.value, context_settings=CONTEXT_SETTINGS)
    def _group():
        pass

    web_modules = [
        module for module in default_registry.by_phase(phase)
        if module.id.startswith("web.")
    ]
    if web_modules:
        _group.add_command(_make_all_command(phase))
    for module in web_modules:
        _group.add_command(_make_leaf_command(module))
    return _group


def _parse_headers(raw_headers) -> dict:
    parsed: dict[str, str] = {}
    for raw in raw_headers:
        if ":" not in raw:
            raise click.BadParameter(
                f"invalid header {raw!r}: expected 'Name: value'", param_hint="--header"
            )
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise click.BadParameter(
                f"invalid header {raw!r}: header name must not be empty", param_hint="--header"
            )
        parsed[name] = value.strip()
    return parsed


@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def http():
    """Raw HTTP requests: ad-hoc probing without writing a module (DESIGN.md §5.4)."""


@http.command("request")
@click.argument("method")
@click.argument("url")
@click.option("--data", default=None, help="request body to send")
@click.option("--header", "headers", multiple=True, help="request header as 'Name: value' (repeatable)")
@click.option("--follow-redirects/--no-follow-redirects", default=False, show_default=True,
              help="follow HTTP redirects (default: do not follow)")
@click.option("--timeout", type=float, default=10.0, show_default=True,
              help="request timeout in seconds")
@web_auth_options
@click.pass_context
def http_request(ctx, method, url, data, headers, follow_redirects, timeout,
                 username, password, session_cookie, bearer_token, api_key, anonymous, insecure, proxy):
    """froot web http request METHOD URL [--data BODY] [--header 'Name: value']"""
    state: CliState = ctx.obj
    try:
        require_scope(state).check(url)
    except ScopeError as exc:
        raise click.ClickException(str(exc))

    parsed_headers = _parse_headers(headers)
    try:
        auth = build_web_auth(
            base_url=url, username=username, password=password,
            session_cookie=session_cookie, bearer_token=bearer_token, api_key=api_key,
            anonymous=anonymous, insecure=insecure, proxy=proxy,
        )
    except WebAuthError as exc:
        raise click.ClickException(str(exc))

    try:
        client = HttpClient(auth).connect()
        try:
            resp = client.request(
                method, "",
                data=data, headers=parsed_headers,
                follow_redirects=follow_redirects, timeout=timeout,
            )
        finally:
            client.close()
    except HttpError as exc:
        raise click.ClickException(str(exc))

    state.audit.record(
        operator=state.operator, engagement_id=state.engagement.engagement_id,
        module_id="web.http.request", attack_ids=(), target=url,
        params={"method": method, "follow_redirects": follow_redirects, "timeout": timeout},
        scope_verdict="allowed", impact=Impact.READ_ONLY.value, result="ok",
        correlation_id="web-http-request",
    )

    click.echo(f"HTTP {resp.status_code}")
    for name, value in (resp.headers or {}).items():
        click.echo(f"{name}: {value}")
    click.echo("")
    click.echo(resp.text or "")


def register(cli: click.Group) -> None:
    """Attach the `web` group (and, inside it, every web phase sub-group and
    the `http` utility group) to the root `cli`. Called once from
    `froot/cli/main.py`, mirroring AD's `froot.domains.ad.cli.register()`.

    `discover()` runs here, before the phase groups are built, because the
    leaf commands are generated from the registry at import time (exactly
    like AD's register()); `build_state()`'s later discover() call is a
    cheap, idempotent no-op because importlib caches the module files."""

    default_registry.discover(MODULE_PACKAGE)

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

    web.add_command(http)
    cli.add_command(web)
