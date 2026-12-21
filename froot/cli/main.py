"""CLI entrypoint / composition root.

This file wires the root `froot` command group and nothing else — it is
deliberately thin so the AD and web domains can each own their own CLI
surface without touching this file or each other. The grammar is:

    froot <ad-phase> <action> -i IP|--hostname NAME [flags]   # AD modules
    froot <ad-phase> all | -all | --all  -i IP|--hostname NAME # AD "all" sweep (READ_ONLY modules only)
    froot exec smbexec|psexec|wmiexec|dcomexec -i IP|--hostname NAME --command '...' [flags] # one-shot remote exec
    froot ldap|adcs ...                                         # AD utility groups
    froot client smb|ftp|rpcclient|mssql -i IP|--hostname NAME [flags] # protocol-client shells
    froot winrm -i IP|--hostname NAME [flags]                   # remote-exec shell
    froot web <phase> <action> [base_url] [flags]               # web modules

Adding a module never touches this file: drop a Module subclass under
froot/domains/ad/modules/<phase>/ or froot/domains/web/modules/<phase>/
and it is auto-discovered (core/registry.py) and gets a CLI command for
free, generated straight from the Module's metadata (core/module.py
`help_text()`), so documentation can never drift from behavior.

See ARCHITECTURE.md for the full domain-split rationale and module-authoring
guide for both AD and web.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import click

import froot.domains.ad.cli as ad_cli
import froot.domains.web.cli as web_cli
from froot.cli.common import AliasGroup, CONTEXT_SETTINGS, build_state


@click.group(cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
@click.option("-e", "--engagement", "engagement_path", default=None, envvar="FROOT_ENGAGEMENT",
              help="path to the engagement scope config (required for any network action). "
                   "Can also be set once via `export FROOT_ENGAGEMENT=<path>` instead of passing -e every time.")
@click.pass_context
def cli(ctx, engagement_path):
    """froot — modular penetration testing framework (AD + web).

    Grammar:  froot <group> <action> -i IP|--hostname NAME [flags]
    AD groups:   enum rpc kerberos exec | ldap adcs | client (smb/ftp/rpcclient/mssql) | winrm
    Web groups:  web <phase> <action>

    Every network-touching command requires -e/--engagement pointing at an
    engagement scope config (see config/engagement.example.yaml).
    """
    # --graph-db/--audit-log/--operator were removed as CLI options (never
    # worth the surface — nobody wanted anything but the defaults); they
    # still exist as build_state() params, just always called with the
    # fixed defaults here.
    Path(".froot").mkdir(exist_ok=True)
    try:
        ctx.obj = build_state(
            engagement_path, ".froot/graph.db", ".froot/audit.jsonl", os.environ.get("USER", "unknown"),
            discover_packages=(ad_cli.MODULE_PACKAGE, web_cli.MODULE_PACKAGE),
        )
    except Exception as exc:  # config parse errors etc.
        click.secho(f"error loading engagement config: {exc}", fg="red", err=True)
        sys.exit(1)


ad_cli.register(cli)
web_cli.register(cli)


if __name__ == "__main__":
    cli()
