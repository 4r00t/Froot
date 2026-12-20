"""enum.lookup-sid — brute-force RIDs over LSAT SID->name lookup to
enumerate local or domain accounts without needing any particular
directory read right (DESIGN.md §3.2). Mirrors Impacket's lookupsid.py.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.rpc_client import RpcClient

BATCH_SIZE = 1000


class LookupSidModule(Module):
    id = "enum.lookup-sid"
    phase = Phase.ENUM
    attack_ids = ("T1069", "T1087")
    summary = "Brute-force RIDs over LSAT SID->name lookup to enumerate local/domain accounts"
    mirrors = "Impacket lookupsid.py"
    requires = ("SMB_REACHABLE", "VALID_CREDENTIAL")
    options = (
        (("--max-rid",), {"default": 4000, "type": int, "help": "highest RID to brute-force (default: 4000)"}),
        (("--domain-sid",), {"is_flag": True, "default": False,
                              "help": "brute-force the AD domain SID instead of this host's local account-domain SID"}),
    )

    def _base_sid(self, client: RpcClient, ctx: ModuleContext) -> str:
        return client.lsaquery()["sid"] if ctx.params["domain_sid"] else client.account_domain_sid()

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        max_rid = ctx.params["max_rid"]

        client = RpcClient(target, ctx.auth).connect()
        try:
            base_sid = self._base_sid(client, ctx)
            findings = []
            for start in range(0, max_rid + 1, BATCH_SIZE):
                end = min(start + BATCH_SIZE, max_rid + 1)
                sids = [f"{base_sid}-{rid}" for rid in range(start, end)]
                for sid, domain, name, use in client.lookup_sids(sids):
                    findings.append(
                        Finding(
                            summary=f"{sid}: {domain}\\{name} ({use})",
                            data={"sid": sid, "domain": domain, "name": name, "type": use},
                        )
                    )
        finally:
            client.close()

        if not findings:
            findings.append(Finding(summary=f"no SIDs resolved under {base_sid}-0..{max_rid}"))
        return ModuleResult(findings=findings)

    def dry_run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        max_rid = ctx.params["max_rid"]
        client = RpcClient(target, ctx.auth).connect()
        try:
            base_sid = self._base_sid(client, ctx)
        finally:
            client.close()
        return ModuleResult(
            findings=[Finding(summary=f"would brute-force {base_sid}-0 through {base_sid}-{max_rid} (no write performed)")]
        )


default_registry.register(LookupSidModule())
