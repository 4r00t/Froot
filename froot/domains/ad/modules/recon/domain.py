"""recon.domain — domain/forest identification via LDAP rootDSE (DESIGN.md §3.1).

Mirrors: CLDAP ping / `nmap --script ldap-rootdse` / PowerView's
Get-Domain. First module in the "vertical slice" (DESIGN.md §6.2 step 3) —
proves the LDAP protocol stack end-to-end and seeds the graph with the
Domain node everything else attaches to.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.model.graph import Node, NodeKind
from froot.domains.ad.proto.ldap_client import LdapClient


class RootDseModule(Module):
    id = "recon.domain"
    phase = Phase.RECON
    attack_ids = ("T1590.001",)
    summary = "Identify the target domain/forest via LDAP rootDSE"
    mirrors = "CLDAP ping / PowerView Get-Domain"
    produces = ("DOMAIN_ENUMERATED",)
    options = (
        (("--base",), {"help": "override the LDAP search base"}),
    )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = LdapClient(target, ctx.auth).connect()
        try:
            info = client.rootdse()
        finally:
            client.close()

        domain_name = ctx.auth.domain or ""
        default_nc = info.get("defaultNamingContext", [""])
        if default_nc:
            dn = default_nc[0] if isinstance(default_nc, list) else default_nc
            domain_name = ".".join(
                part.split("=", 1)[1] for part in dn.split(",") if part.upper().startswith("DC=")
            ) or domain_name

        node = Node(id=f"domain:{domain_name.lower()}", kind=NodeKind.DOMAIN, name=domain_name, properties=info)
        ctx.graph.upsert_node(node)

        return ModuleResult(
            findings=[
                Finding(
                    summary=f"Identified domain '{domain_name}' via {target}",
                    data={"rootDSE": info},
                )
            ],
            graph_mutations=[node],
        )


default_registry.register(RootDseModule())
