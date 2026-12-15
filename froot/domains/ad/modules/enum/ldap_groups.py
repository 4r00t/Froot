"""enum.ldap.groups — enumerate domain groups + membership (DESIGN.md §3.2).

Mirrors: PowerView Get-DomainGroup / Impacket's group enum / NetExec --groups.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.model.graph import Edge, Node, NodeKind
from froot.domains.ad.proto.ldap_client import LdapClient

GROUP_FILTER = "(objectClass=group)"
ATTRS = ["sAMAccountName", "distinguishedName", "objectSid", "member", "description", "info",
         "adminCount", "whenCreated"]


class LdapGroupsModule(Module):
    id = "enum.ldap.groups"
    phase = Phase.ENUM
    attack_ids = ("T1069.002",)
    summary = "Enumerate domain groups and their membership over LDAP"
    mirrors = "PowerView Get-DomainGroup / Get-DomainGroupMember"
    requires = ("LDAP_REACHABLE", "VALID_CREDENTIAL")
    produces = ("GRAPH_POPULATED",)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = LdapClient(target, ctx.auth).connect()
        try:
            results = client.search(GROUP_FILTER, attributes=ATTRS)
        finally:
            client.close()

        findings, nodes, edges = [], [], []
        for r in results:
            sam = r.attributes.get("sAMAccountName") or r.dn
            # DN-as-identity (see enum/ldap_users.py). The group's `member`
            # attribute already lists each member's own DN verbatim, so
            # using that DN directly as the edge source is guaranteed to
            # match the member's own node id once enum.ldap.users/computers
            # (or a future nested-group pass) writes that node — no SID
            # lookup required, and no more orphaned MemberOf edges.
            group_id = r.dn
            node = Node(id=group_id, kind=NodeKind.GROUP, name=str(sam),
                        properties={k: v for k, v in r.attributes.items() if v})
            nodes.append(node)
            ctx.graph.upsert_node(node)

            for member_dn in r.attributes.get("member") or []:
                edge = Edge(source=member_dn, target=group_id, kind="MemberOf",
                             source_module=self.id)
                edges.append(edge)
                ctx.graph.upsert_edge(edge)

            notes = " | ".join(str(v) for v in (r.attributes.get("description"), r.attributes.get("info")) if v)
            summary = f"group: {sam} ({len(r.attributes.get('member') or [])} members)" + (f"  [{notes}]" if notes else "")
            findings.append(Finding(summary=summary))

        return ModuleResult(findings=findings, graph_mutations=nodes + edges, raw=results)


default_registry.register(LdapGroupsModule())
