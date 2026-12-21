"""lateral.psexec — run one command on the target via a RemComSvc service
(DESIGN.md §9 P2 "lateral movement v1"). Mirrors Impacket's psexec.py
(RemComSvc-based, not the legacy Sysinternals protocol).

STATE_CHANGING: installs and uninstalls a real service on the target and
runs as SYSTEM, so it goes through the engine's confirmation gate like
every other write action.
"""
from __future__ import annotations

from froot.core.module import Finding, Impact, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.psexec_client import PsexecClient, PsexecError


class PsexecModule(Module):
    id = "lateral.psexec"
    phase = Phase.LATERAL
    attack_ids = ("T1021.002", "T1569.002")
    impact = Impact.STATE_CHANGING
    summary = "Run one command via a RemComSvc service (runs as SYSTEM)"
    mirrors = "Impacket psexec.py"
    requires = ("SMB_REACHABLE", "VALID_CREDENTIAL")
    options = (
        (("--command",), {"required": True, "help": "command to run on the target"}),
        (("--service-name",), {"default": None, "help": "service name to use (default: random)"}),
    )

    def help_text(self) -> str:
        return super().help_text().replace(f"froot {self.phase.value} ", "froot exec ", 1)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = PsexecClient(target, ctx.auth, service_name=ctx.params["service_name"])
        try:
            client.connect()
            result = client.exec(ctx.params["command"])
        except PsexecError as exc:
            return ModuleResult(findings=[Finding(summary=f"psexec failed: {exc}", severity="low")])
        finally:
            client.close()

        return ModuleResult(
            findings=[
                Finding(
                    summary=f"ran '{ctx.params['command']}' as SYSTEM (errorCode={result.error_code}, "
                            f"returnCode={result.return_code}): {result.output.strip() or '(no output)'}",
                    severity="critical",
                    data={"command": ctx.params["command"], "output": result.output,
                          "error_code": result.error_code, "return_code": result.return_code},
                )
            ]
        )

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        return ModuleResult(
            findings=[
                Finding(
                    summary=f"would install a RemComSvc service on {ctx.require_target()} to run "
                            f"'{ctx.params['command']}' as SYSTEM (no write performed)"
                )
            ]
        )


default_registry.register(PsexecModule())
