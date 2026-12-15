"""enum.ldap.users — enumerate domain user objects (DESIGN.md §3.2).

Mirrors: PowerView Get-DomainUser / Impacket GetADUsers / NetExec --users.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.model.graph import Node, NodeKind
from froot.domains.ad.proto.ldap_client import LdapClient

USER_FILTER = "(&(objectCategory=person)(objectClass=user))"
ATTRS = [
    "sAMAccountName", "distinguishedName", "objectSid", "memberOf", "primaryGroupID",
    "userAccountControl", "description", "info", "adminCount", "servicePrincipalName",
    "lastLogon", "lastLogonTimestamp", "pwdLastSet", "whenCreated", "sIDHistory",
]


class LdapUsersModule(Module):
    id = "enum.ldap.users"
    phase = Phase.ENUM
    attack_ids = ("T1087.002",)
    summary = "Enumerate domain user accounts over LDAP"
    mirrors = "PowerView Get-DomainUser / Impacket GetADUsers"
    requires = ("LDAP_REACHABLE", "VALID_CREDENTIAL")
    produces = ("GRAPH_POPULATED",)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = LdapClient(target, ctx.auth).connect()
        try:
            results = client.search(USER_FILTER, attributes=ATTRS)
        finally:
            client.close()

        findings, nodes = [], []
        for r in results:
            sam = r.attributes.get("sAMAccountName") or r.dn
            # Node identity is the DN, not objectSid: enum.ldap.groups's
            # `member` attribute gives member DNs directly, with no extra
            # SID lookup, so every module must agree on DN-as-identity for
            # MemberOf (and future ACL) edges to resolve against real nodes
            # (see DESIGN.md §7 "graph accuracy" — this was previously a bug:
            # groups kept edges keyed by DN while users/computers were keyed
            # by SID, so no MemberOf edge was ever reachable from a query).
            node = Node(
                id=r.dn,
                kind=NodeKind.USER,
                name=str(sam),
                properties={k: v for k, v in r.attributes.items() if v},
            )
            nodes.append(node)
            ctx.graph.upsert_node(node)
            # "description"/"info" are the two free-text AD fields operators
            # actually read (notes, often leaked creds in a lab) — surface
            # them instead of leaving them buried in --output json only.
            notes = " | ".join(str(v) for v in (r.attributes.get("description"), r.attributes.get("info")) if v)
            summary = f"user: {sam}" + (f"  [{notes}]" if notes else "")
            findings.append(Finding(summary=summary, data=r.attributes))

        return ModuleResult(findings=findings, graph_mutations=nodes, raw=results)


default_registry.register(LdapUsersModule())
