"""lateral.smbexec — run one command on the target via a transient Windows
service (SCMR), output redirected through an admin share (DESIGN.md §9 P2
"lateral movement v1"). Mirrors Impacket's smbexec.py (SHARE mode).

STATE_CHANGING: creates and deletes a real service on the target, so it
goes through the engine's confirmation gate like every other write action.
"""
from __future__ import annotations

import click

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.smbexec_client import SmbexecClient, SmbexecError


class SmbexecModule(Module):
    id = "lateral.smbexec"
    phase = Phase.LATERAL
    attack_ids = ("T1021.002", "T1569.002")
    impact = Impact.STATE_CHANGING
    summary = "Run one command via a transient SCMR service, output through an admin share"
    mirrors = "Impacket smbexec.py"
    requires = ("SMB_REACHABLE", "VALID_CREDENTIAL")
    options = (
        (("--command",), {"required": True, "help": "command to run on the target"}),
        (("--share",), {"default": "C$", "help": "admin share to redirect output through (default C$)"}),
        (("--shell-type",), {"default": "cmd", "type": click.Choice(["cmd", "powershell"]),
                              "help": "command processor (default cmd)"}),
        (("--service-name",), {"default": None, "help": "service name to use (default: random)"}),
    )

    def help_text(self) -> str:
        return super().help_text().replace(f"froot {self.phase.value} ", "froot exec ", 1)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = SmbexecClient(
            target, ctx.auth, share=ctx.params["share"], service_name=ctx.params["service_name"],
        )
        try:
            client.connect()
            result = client.exec(ctx.params["command"], shell_type=ctx.params["shell_type"])
        except SmbexecError as exc:
            return ModuleResult(findings=[Finding(summary=f"smbexec failed: {exc}", severity="low")])
        finally:
            client.close()

        return ModuleResult(
            findings=[
                Finding(
                    summary=f"ran '{ctx.params['command']}' via service '{result.service_name}': "
                            f"{result.output.strip() or '(no output)'}",
                    severity="critical", data={"command": ctx.params["command"], "output": result.output},
                )
            ]
        )

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult(
            findings=[
                Finding(
                    summary=f"would create a temporary service on {ctx.require_target()} to run "
                            f"'{ctx.params['command']}' via {ctx.params['share']} (no write performed)"
                )
            ]
        )


default_registry.register(SmbexecModule())
