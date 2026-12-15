"""enum.smb.shares — enumerate SMB shares on a host (DESIGN.md §3.2).

Mirrors: NetExec --shares / Impacket's smbclient / PowerView's Find-DomainShare.
Exercises the SMB leg of the protocol stack (impacket SMBConnection).
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.smb_client import SmbClient


class SmbSharesModule(Module):
    id = "enum.smb.shares"
    phase = Phase.ENUM
    attack_ids = ("T1135",)
    summary = "Enumerate SMB shares exposed by a host"
    mirrors = "NetExec --shares / PowerView Find-DomainShare"
    requires = ("SMB_REACHABLE", "VALID_CREDENTIAL")

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = SmbClient(target, ctx.auth).connect()
        try:
            shares = client.list_shares()
        finally:
            client.close()

        findings = [
            Finding(
                summary=f"share: {s.name}" + (f" ({s.remark})" if s.remark else ""),
                data={"name": s.name, "remark": s.remark, "special": s.is_special},
            )
            for s in shares
        ]
        return ModuleResult(findings=findings, raw=shares)


default_registry.register(SmbSharesModule())
