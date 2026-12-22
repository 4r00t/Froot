"""kerberos.get-tgt — request a TGT for the authenticated operator
(password/hash/AES key) and save it as a ccache file, ready to use with
-k/--kerberos (KRB5CCNAME) on any other command (DESIGN.md §5 credential-
access). Mirrors Impacket's getTGT.py — password/hash/aesKey only, no
PKINIT/certificate support (that would need a certificate-handling story
this project doesn't have yet).

READ_ONLY: nothing is written to AD — the only write is the local ccache
file, same category as --zip on `enum collect-bloodhound`.
"""
from __future__ import annotations

import os

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.kerberos_client import KerberosRoastError, get_tgt, save_ccache


class GetTgtModule(Module):
    id = "kerberos.get-tgt"
    phase = Phase.CREDACCESS
    attack_ids = ("T1558",)
    summary = "Request a TGT (or a Service Ticket, with --service) and save it as a ccache file"
    mirrors = "Impacket getTGT.py"
    requires = ("VALID_CREDENTIAL",)
    options = (
        (("--service",), {"default": None, "help": "SPN to request a Service Ticket for directly, instead of a TGT"}),
        (("--out",), {"default": None, "help": "ccache output path (default: <username>.ccache)"}),
    )

    def help_text(self) -> str:
        return super().help_text().replace(f"froot {self.phase.value} ", "froot kerberos ", 1)

    def _out_path(self, ctx: ModuleContext) -> str:
        return ctx.params["out"] or f"{ctx.auth.username}.ccache"

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        out_path = self._out_path(ctx)

        try:
            ticket, old_session_key = get_tgt(target, ctx.auth, service=ctx.params["service"])
        except KerberosRoastError as exc:
            return ModuleResult(findings=[Finding(summary=f"get-tgt failed: {exc}", severity="low")])

        save_ccache(ticket, old_session_key, out_path)
        kind = f"Service Ticket for {ctx.params['service']}" if ctx.params["service"] else "TGT"
        return ModuleResult(
            findings=[
                Finding(
                    summary=f"saved {kind} for {ctx.auth.principal} to {out_path} "
                            f"(export KRB5CCNAME={os.path.abspath(out_path)} to use it with -k)",
                    severity="info", data={"path": out_path},
                )
            ]
        )

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        out_path = self._out_path(ctx)
        kind = f"Service Ticket for {ctx.params['service']}" if ctx.params["service"] else "TGT"
        return ModuleResult(
            findings=[Finding(summary=f"would request a {kind} for {ctx.auth.principal} and save it to {out_path}")]
        )


default_registry.register(GetTgtModule())
