"""lateral.wmiexec — run one command on the target via WMI's
Win32_Process.Create over DCOM (DESIGN.md §9 P2 "lateral movement v1").
Mirrors Impacket's wmiexec.py. No service created — quieter than
smbexec/psexec, and runs as the authenticated user rather than SYSTEM.

STATE_CHANGING: spawns a real process on the target, so it goes through the
engine's confirmation gate like every other write action.
"""
from __future__ import annotations

import click

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.wmiexec_client import WmiexecClient, WmiexecError


class WmiexecModule(Module):
    id = "lateral.wmiexec"
    phase = Phase.LATERAL
    attack_ids = ("T1047", "T1569.002")
    impact = Impact.STATE_CHANGING
    summary = "Run one command via WMI Win32_Process.Create over DCOM (runs as the authenticated user)"
    mirrors = "Impacket wmiexec.py"
    requires = ("SMB_REACHABLE", "VALID_CREDENTIAL")
    options = (
        (("--command",), {"required": True, "help": "command to run on the target"}),
        (("--share",), {"default": "ADMIN$", "help": "admin share to redirect output through (default ADMIN$)"}),
        (("--shell-type",), {"default": "cmd", "type": click.Choice(["cmd", "powershell"]),
                              "help": "command processor (default cmd)"}),
    )

    def help_text(self) -> str:
        return super().help_text().replace(f"froot {self.phase.value} ", "froot exec ", 1)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = WmiexecClient(target, ctx.auth, share=ctx.params["share"])
        try:
            client.connect()
            result = client.exec(ctx.params["command"], shell_type=ctx.params["shell_type"])
        except WmiexecError as exc:
            return ModuleResult(findings=[Finding(summary=f"wmiexec failed: {exc}", severity="low")])
        finally:
            client.close()

        return ModuleResult(
            findings=[
                Finding(
                    summary=f"ran '{ctx.params['command']}' via Win32_Process.Create: "
                            f"{result.output.strip() or '(no output)'}",
                    severity="critical", data={"command": ctx.params["command"], "output": result.output},
                )
            ]
        )

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult(
            findings=[
                Finding(
                    summary=f"would run '{ctx.params['command']}' on {ctx.require_target()} via "
                            f"Win32_Process.Create, output through {ctx.params['share']} (no write performed)"
                )
            ]
        )


default_registry.register(WmiexecModule())
