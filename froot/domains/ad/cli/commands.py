"""AD domain CLI wiring: everything that used to be hand-written directly
into `froot/cli/main.py` before the AD/web split. Owns the AD attack-phase
groups (recon/enum/access/cred/lateral/privesc/dominance), the
`collect-bloodhound` one-shot export, and the `ldap`/`acl`/`adcs` utility
groups.

`register(cli)` is the single entry point the composition root
(`froot/cli/main.py`) calls — nothing outside this package reaches into
these internals, which is what lets the web domain's CLI (`froot/domains/
web/cli`) exist without ever importing this module, and vice versa.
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
from froot.domains.ad.cli.auth_flags import auth_options, build_auth
from froot.domains.ad.proto.auth import AuthError
from froot.domains.ad.proto.ldap_client import DEFAULT_ATTRIBUTES, LdapClient
from froot.model.graph import INTERESTING_RIGHTS

MODULE_PACKAGE = "froot.domains.ad.modules"

MODULE_PHASES = [
    Phase.RECON, Phase.ENUM, Phase.ACCESS, Phase.CREDACCESS,
    Phase.LATERAL, Phase.PRIVESC, Phase.DOMINANCE,
]


# ---------------------------------------------------------------------------
# Dynamic per-phase groups, built from whatever AD modules are registered.
# ---------------------------------------------------------------------------

def _make_leaf_command(module) -> click.Command:
    @click.argument("targets", nargs=-1, required=True)
    @auth_options
    @click.option("--dry-run", is_flag=True, default=False, help="preview the action without executing it")
    @click.pass_context
    def _cmd(ctx, targets, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos,
              local_auth, no_pass, dry_run, **module_params):
        state: CliState = ctx.obj
        engine = make_engine(state)
        try:
            auth = build_auth(
                username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
                domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
            )
        except AuthError as exc:
            raise click.ClickException(str(exc))
        auth.register_with_store(state.store, source_module=module.id)

        outcomes = engine.run(
            module, targets=list(targets), params=module_params, auth=auth,
            dry_run=dry_run, confirm=interactive_confirm,
        )
        echo_outcomes(outcomes)
        if any(o.error for o in outcomes):
            sys.exit(1)

    for names, kwargs in module.options:
        _cmd = click.option(*names, **kwargs)(_cmd)

    _cmd.__doc__ = module.help_text()
    return click.command(name=module.id.split(".", 1)[1].replace(".", "-"), help=module.help_text())(_cmd)


def _make_all_command(phase: Phase) -> click.Command:
    @click.argument("targets", nargs=-1, required=True)
    @auth_options
    @click.pass_context
    def _all_cmd(ctx, targets, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos,
                  local_auth, no_pass):
        """Run every read-only module in this group (DESIGN.md §5.1)."""
        state: CliState = ctx.obj
        engine = make_engine(state)
        try:
            auth = build_auth(
                username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
                domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
            )
        except AuthError as exc:
            raise click.ClickException(str(exc))
        auth.register_with_store(state.store, source_module=f"{phase.value}.all")

        caps = {"LDAP_REACHABLE", "SMB_REACHABLE", "VALID_CREDENTIAL", "DOMAIN_ENUMERATED"}
        results = engine.run_group_all(phase, targets=list(targets), params={}, auth=auth, available_capabilities=caps)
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

    _group.add_command(_make_all_command(phase))
    for module in default_registry.by_phase(phase):
        _group.add_command(_make_leaf_command(module))
    return _group


@click.command("collect-bloodhound")
@click.argument("target")
@click.argument("output", type=click.Path())
@auth_options
@click.pass_context
def _enum_collect_bloodhound(ctx, target, output, username, password, ask_pass, nt_hash, aes_key, domain,
                              dc_ip, kerberos, local_auth, no_pass):
    """froot enum collect-bloodhound TARGET OUTPUT.zip -d domain -u user -A

    One-shot collection with NO persistence (never reads or writes
    .froot/graph.db): ONE generic LDAP sweep over the whole domain naming
    context, classifying every object by its real AD class and decoding its
    ACL in the same pass — mirrors bloodyAD's own `get bloodhound` pipeline
    (froot/domains/ad/model/bloodhound_collect.py), not Froot's older
    per-type enum modules, which only ever scanned user/group objects for
    ACLs and so could never see DCSync (two extended rights that only exist
    on the *domain root's* own security descriptor) or OU/GPO/Container
    objects at all. See froot/domains/ad/model/bloodhound_export.py for the
    per-type JSON schema, ported from badldap's own BloodHound dumper."""
    from froot.domains.ad.model.bloodhound_collect import collect
    from froot.domains.ad.model.bloodhound_export import build_bloodhound_export, write_bloodhound_zip

    state: CliState = ctx.obj
    scope = require_scope(state)
    scope.check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="enum.collect-bloodhound")

    click.echo(f"collecting from {target} (one LDAP sweep, classifying every object type)...")
    graph = collect(target, auth)
    click.echo(
        f"collected {graph.node_count()} objects, {graph.edge_count()} edges "
        f"— nothing saved to disk"
    )

    export = build_bloodhound_export(graph, domain)
    write_bloodhound_zip(export, output)
    counts = ", ".join(f"{k}={v['meta']['count']}" for k, v in export.items())
    click.echo(f"wrote {output} ({counts}) — collected fresh, nothing saved to disk")


# ---------------------------------------------------------------------------
# Utility groups: ldap (custom queries, §5.4), acl (rights queries, §5.6),
# adcs (vuln discovery, §5.5).
# ---------------------------------------------------------------------------

@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def ldap():
    """Raw LDAP access: custom filters, ad-hoc attribute pulls (DESIGN.md §5.4)."""


@ldap.command("query")
@click.argument("target")
@click.option("--filter", "ldap_filter", required=True, help="RFC 4515 LDAP filter")
@click.option("--attributes", default=None, help="comma-separated attribute list (default: common set)")
@click.option("--base", default=None, help="search base DN (default: domain naming context)")
@click.option("--scope", "ldap_scope", default="subtree", type=click.Choice(["base", "onelevel", "subtree"]))
@click.option("--output", "fmt", default="table", type=click.Choice(["table", "json"]))
@auth_options
@click.pass_context
def ldap_query(ctx, target, ldap_filter, attributes, base, ldap_scope, fmt,
                username, password, ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot ldap query --filter '(...)' [--attributes a,b,c]"""
    state: CliState = ctx.obj
    scope_guard = require_scope(state)
    scope_guard.check(target)
    try:
        auth = build_auth(username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
                           domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass)
    except AuthError as exc:
        raise click.ClickException(str(exc))

    attrs = attributes.split(",") if attributes else DEFAULT_ATTRIBUTES
    client = LdapClient(target, auth).connect()
    try:
        results = client.search(ldap_filter, attributes=attrs, base=base, scope=ldap_scope)
    finally:
        client.close()

    state.audit.record(
        operator=state.operator, engagement_id=state.engagement.engagement_id, module_id="ldap.query",
        attack_ids=(), target=target, params={"filter": ldap_filter}, scope_verdict="allowed",
        impact=Impact.READ_ONLY.value, result="ok", correlation_id="ldap-query",
    )

    import json as _json
    for r in results:
        if fmt == "json":
            click.echo(_json.dumps({"dn": r.dn, **r.attributes}, default=str))
        else:
            click.echo(r.dn)
            for k, v in r.attributes.items():
                if v:
                    click.echo(f"    {k}: {v}")


@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def acl():
    """Rights queries over the collected ACL graph (DESIGN.md §5.6)."""


@acl.command("from")
@click.argument("principal")
@click.option("--to", "to_target", default=None, help="restrict to rights over this specific target")
@click.option("--rights", default="all", help="'all' or 'interesting' (GenericAll/WriteDacl/...)")
@click.option("--path", "do_path", is_flag=True, default=False, help="shortest attack path instead of direct edges")
@click.pass_context
def acl_from(ctx, principal, to_target, rights, do_path):
    """froot acl from PRINCIPAL [--to TARGET] — rights PRINCIPAL holds over TARGET (or everything)."""
    state: CliState = ctx.obj
    node = state.graph.find_node_by_name(principal)
    if not node:
        raise click.ClickException(f"no graph node named '{principal}' — run enum first to populate the graph")

    right_filter = INTERESTING_RIGHTS if rights == "interesting" else None

    if do_path:
        if not to_target:
            raise click.ClickException("--path requires --to <target>")
        target_node = state.graph.find_node_by_name(to_target)
        if not target_node:
            raise click.ClickException(f"no graph node named '{to_target}'")
        path = state.graph.shortest_path(node.id, target_node.id)
        if path is None:
            click.echo(f"no path found from {principal} to {to_target}")
            return
        for edge in path:
            src = state.graph.get_node(edge.source)
            dst = state.graph.get_node(edge.target)
            click.echo(f"{(src.name if src else edge.source)} --[{edge.kind}]--> {(dst.name if dst else edge.target)}")
        return

    target_node = state.graph.find_node_by_name(to_target) if to_target else None
    edges = state.graph.edges_from(node.id, rights=right_filter)
    if target_node:
        edges = [e for e in edges if e.target == target_node.id]
    if not edges:
        click.echo(f"no matching ACEs from '{principal}'")
        return
    for edge in edges:
        dst = state.graph.get_node(edge.target)
        click.echo(f"{principal} --[{edge.kind}]--> {(dst.name if dst else edge.target)}")


@acl.command("to")
@click.argument("target")
@click.option("--rights", default="all", help="'all' or 'interesting'")
@click.pass_context
def acl_to(ctx, target, rights):
    """froot acl to TARGET — every principal with rights over TARGET."""
    state: CliState = ctx.obj
    node = state.graph.find_node_by_name(target)
    if not node:
        raise click.ClickException(f"no graph node named '{target}' — run enum first to populate the graph")
    right_filter = INTERESTING_RIGHTS if rights == "interesting" else None
    edges = state.graph.edges_to(node.id, rights=right_filter)
    if not edges:
        click.echo(f"no matching ACEs onto '{target}'")
        return
    for edge in edges:
        src = state.graph.get_node(edge.source)
        click.echo(f"{(src.name if src else edge.source)} --[{edge.kind}]--> {target}")


@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def adcs():
    """AD CS enumeration & vulnerability identification (DESIGN.md §5.5).

    Note: full ESC-class detection ships in roadmap milestone P3
    (cred.adcs / privesc.adcs). This group is wired now so the CLI surface
    is stable; `find` currently reports CA/template presence only.
    """


@adcs.command("find")
@click.argument("target")
@click.option("--vulnerable", is_flag=True, default=False, help="only report flagged misconfigurations")
@click.option("--esc", default=None, help="comma-separated ESC classes to filter on, e.g. 1,8")
@auth_options
@click.pass_context
def adcs_find(ctx, target, vulnerable, esc, username, password, ask_pass, nt_hash, aes_key, domain,
              dc_ip, kerberos, local_auth, no_pass):
    """froot adcs find [--vulnerable] [--esc 1,8] — enumerate CAs/templates."""
    state: CliState = ctx.obj
    require_scope(state).check(target)
    click.secho(
        "[i] ESC-class vulnerability detection is planned for roadmap milestone P3 "
        "(see DESIGN.md §5.5 / §9) — not yet implemented in Phase 0.",
        fg="yellow",
    )


def register(cli: click.Group) -> None:
    """Attach every AD command/group to the root `cli`. Called once from
    `froot/cli/main.py`, at import time.

    `discover()` runs here, not only inside `cli/common.py::build_state()`,
    because the phase-group leaf commands (`_make_leaf_command`) are built
    right now, at import time, from whatever is in the registry at this
    exact moment — unlike `all` (which calls `engine.run_group_all()` at
    *invocation* time, so it only ever needs the registry populated by the
    time the command actually runs). `build_state()`'s own discover() call
    is what the web domain's web module leaf commands rely on identically;
    re-running discover() here is a cheap, idempotent no-op by the time
    that happens (importlib caches modules, so the module files' own
    `default_registry.register(...)` calls only ever execute once)."""
    default_registry.discover(MODULE_PACKAGE)
    for phase in MODULE_PHASES:
        group = _build_phase_group(phase)
        if phase is Phase.ENUM:
            group.add_command(_enum_collect_bloodhound)
        cli.add_command(group)

    cli.add_command(ldap)
    cli.add_command(acl)
    cli.add_command(adcs)
