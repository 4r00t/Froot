"""AD domain CLI wiring: everything that used to be hand-written directly
into `froot/cli/main.py` before the AD/web split. Owns the AD attack-phase
groups (enum/rpc/kerberos/exec — the latter three are Phase.ACCESS's,
Phase.CREDACCESS's, and Phase.LATERAL's module groups, displayed as
"rpc"/"kerberos"/"exec" via PHASE_GROUP_NAMES below), the
`collect-bloodhound` one-shot export, and the `ldap`/`adcs` utility groups.

recon, enum.ldap.acl and the `acl` utility group were removed (not
implemented, just unregistered) once real AD usage showed they weren't
earning their place: recon.domain only ever decorated the graph with a
Domain node nothing else required; enum.ldap.acl was the only writer of ACL
edges into the local graph and `acl from/to` its only reader, so once
ACL-path analysis moved to `collect-bloodhound` + BloodHound CE, both sides
of that pair were dead weight. lateral/privesc/dominance never had a
single AD module registered under them; cred got its first modules
(as-reproasting/kerberoasting/password-spray, all raw-Kerberos-AS-REQ
credential-access techniques — displayed as "kerberos" rather than
"roasting" once password-spray joined the other two, since spraying isn't
roasting) and was re-added to MODULE_PHASES. lateral got its first modules
too (smbexec/psexec/wmiexec/dcomexec, all "run one command on the target"
techniques — displayed as "exec" rather than the bare "lateral"). Re-add a
phase here (and write real modules for it) whenever there's something to
run there.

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
    resolve_target,
    target_option,
)
from froot.core.module import Impact, Phase
from froot.core.registry import default_registry
from froot.domains.ad.cli.auth_flags import auth_options, build_auth
from froot.domains.ad.proto.auth import AuthError
from froot.domains.ad.proto.ldap_client import DEFAULT_ATTRIBUTES, LdapClient
from froot.domains.ad.cli.shells import client_group, psexec_shell, winrm_shell

MODULE_PACKAGE = "froot.domains.ad.modules"

MODULE_PHASES = [Phase.ENUM, Phase.ACCESS, Phase.CREDACCESS, Phase.LATERAL]

# `Phase.ACCESS`/`Phase.CREDACCESS`/`Phase.LATERAL` are core enums shared with
# the web domain (their `.value`s, "access"/"cred"/"lateral", feed web's own
# CLI group naming too), so they aren't renamed here. The AD CLI groups built
# from them are displayed as "rpc"/"kerberos"/"exec" instead: set-password/
# add-member mirror `net rpc password`/`net rpc group addmem` (and sit next to
# the real DCE/RPC-speaking `rpcclient` shell, proto/rpc_client.py); as-
# reproasting/kerberoasting/password-spray all speak raw Kerberos AS-REQ,
# hence "kerberos" rather than the bare "cred" — or "roasting", which stopped
# fitting once password-spray (no ticket, nothing to crack offline) joined
# the two roast modules; smbexec/psexec/wmiexec/dcomexec are all "run one
# command on the target over SMB/DCOM" techniques, hence "exec" rather than
# the bare "lateral" (DESIGN.md §9 P2 "lateral movement v1").
PHASE_GROUP_NAMES = {Phase.ACCESS: "rpc", Phase.CREDACCESS: "kerberos", Phase.LATERAL: "exec"}


def _group_name(phase: Phase) -> str:
    return PHASE_GROUP_NAMES.get(phase, phase.value)


# ---------------------------------------------------------------------------
# Dynamic per-phase groups, built from whatever AD modules are registered.
# ---------------------------------------------------------------------------

def _make_leaf_command(module) -> click.Command:
    @target_option
    @auth_options
    @click.option("--dry-run", is_flag=True, default=False, help="preview the action without executing it")
    @click.pass_context
    def _cmd(ctx, target_ip, target_hostname, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip,
              kerberos, local_auth, no_pass, dry_run, **module_params):
        state: CliState = ctx.obj
        target = resolve_target(target_ip, target_hostname)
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
            module, targets=[target], params=module_params, auth=auth,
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
    group_name = _group_name(phase)

    @target_option
    @auth_options
    @click.pass_context
    def _all_cmd(ctx, target_ip, target_hostname, username, password, ask_pass, nt_hash, aes_key, domain,
                  dc_ip, kerberos, local_auth, no_pass):
        """Run every read-only module in this group (DESIGN.md §5.1)."""
        state: CliState = ctx.obj
        target = resolve_target(target_ip, target_hostname)
        engine = make_engine(state)
        try:
            auth = build_auth(
                username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
                domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
            )
        except AuthError as exc:
            raise click.ClickException(str(exc))
        auth.register_with_store(state.store, source_module=f"{group_name}.all")

        caps = {"LDAP_REACHABLE", "SMB_REACHABLE", "VALID_CREDENTIAL", "DOMAIN_ENUMERATED"}
        results = engine.run_group_all(phase, targets=[target], params={}, auth=auth, available_capabilities=caps)
        if not results:
            click.echo(f"(no read-only modules registered yet for group '{group_name}')")
        for module_id, outcomes in results.items():
            click.echo(f"\n== {module_id} ==")
            echo_outcomes(outcomes)

    return click.command(name="all")(_all_cmd)


def _build_phase_group(phase: Phase) -> click.Group:
    @click.group(cls=AliasGroup, name=_group_name(phase), context_settings=CONTEXT_SETTINGS)
    def _group():
        pass

    _group.add_command(_make_all_command(phase))
    for module in default_registry.by_phase(phase):
        _group.add_command(_make_leaf_command(module))
    return _group


@click.command("collect-bloodhound")
@click.option("--zip", "output", required=True, type=click.Path(), help="output .zip filename")
@target_option
@auth_options
@click.pass_context
def _enum_collect_bloodhound(ctx, output, target_ip, target_hostname, username, password, ask_pass, nt_hash,
                              aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot enum collect-bloodhound --zip OUTPUT.zip -i ip|--hostname name -d domain -u user -A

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
    target = resolve_target(target_ip, target_hostname)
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
# Utility groups: ldap (custom queries, §5.4), adcs (vuln discovery, §5.5).
# ---------------------------------------------------------------------------

@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def ldap():
    """Raw LDAP access: custom filters, ad-hoc attribute pulls (DESIGN.md §5.4)."""


@ldap.command("query")
@click.option("--filter", "ldap_filter", required=True, help="RFC 4515 LDAP filter")
@click.option("--attributes", default=None, help="comma-separated attribute list (default: common set)")
@click.option("--base", default=None, help="search base DN (default: domain naming context)")
@click.option("--scope", "ldap_scope", default="subtree", type=click.Choice(["base", "onelevel", "subtree"]))
@click.option("--output", "fmt", default="table", type=click.Choice(["table", "json"]))
@target_option
@auth_options
@click.pass_context
def ldap_query(ctx, target_ip, target_hostname, ldap_filter, attributes, base, ldap_scope, fmt,
                username, password, ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot ldap query -i ip|--hostname name --filter '(...)' [--attributes a,b,c]"""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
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
def adcs():
    """AD CS enumeration & vulnerability identification (DESIGN.md §5.5).

    Note: full ESC-class detection ships in roadmap milestone P3
    (cred.adcs / privesc.adcs). This group is wired now so the CLI surface
    is stable; `find` currently reports CA/template presence only.
    """


@adcs.command("find")
@click.option("--vulnerable", is_flag=True, default=False, help="only report flagged misconfigurations")
@click.option("--esc", default=None, help="comma-separated ESC classes to filter on, e.g. 1,8")
@target_option
@auth_options
@click.pass_context
def adcs_find(ctx, target_ip, target_hostname, vulnerable, esc, username, password, ask_pass, nt_hash,
              aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot adcs find -i ip|--hostname name [--vulnerable] [--esc 1,8] — enumerate CAs/templates."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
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
    cli.add_command(adcs)
    cli.add_command(winrm_shell)
    cli.add_command(psexec_shell)
    cli.add_command(client_group)
