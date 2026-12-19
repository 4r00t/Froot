"""CLI entrypoint / composition root.

This file wires the root `froot` command group and nothing else — it is
deliberately thin so the AD and web domains can each own their own CLI
surface without touching this file or each other. The grammar is:

    froot <ad-phase> <action> [targets] [flags]          # AD modules
    froot <ad-phase> all | -all | --all                  # AD "all" sweep
    froot ldap|adcs ...                                   # AD utility groups
    froot smb|winrm|ftp <target> [flags]                  # interactive shells
    froot web <phase> <action> [base_url] [flags]         # web modules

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
@click.option("--graph-db", default=".froot/graph.db", help="path to the graph store database")
@click.option("--audit-log", default=".froot/audit.jsonl", help="path to the audit log (JSONL)")
@click.option("--operator", default=None, help="operator name for audit records (default: $USER)")
@click.pass_context
def cli(ctx, engagement_path, graph_db, audit_log, operator):
    """froot — modular penetration testing framework (AD + web).

    Grammar:  froot <group> <action> [targets] [flags]
    AD groups:   enum access | ldap adcs | smb winrm ftp (interactive shells)
    Web groups:  web <phase> <action>

    Every network-touching command requires -e/--engagement pointing at an
    engagement scope config (see config/engagement.example.yaml).
    """
    Path(".froot").mkdir(exist_ok=True)
    try:
        ctx.obj = build_state(
            engagement_path, graph_db, audit_log, operator or os.environ.get("USER", "unknown"),
            discover_packages=(ad_cli.MODULE_PACKAGE, web_cli.MODULE_PACKAGE),
        )
    except Exception as exc:  # config parse errors etc.
        click.secho(f"error loading engagement config: {exc}", fg="red", err=True)
        sys.exit(1)


ad_cli.register(cli)
web_cli.register(cli)


if __name__ == "__main__":
    cli()
