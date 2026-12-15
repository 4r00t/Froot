"""enum.ldap.computers — enumerate domain computer objects (DESIGN.md §3.2).

Mirrors: PowerView Get-DomainComputer / NetExec host discovery via LDAP.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.model.graph import Node, NodeKind
from froot.domains.ad.proto.ldap_client import LdapClient

COMPUTER_FILTER = "(objectClass=computer)"
ATTRS = [
    "sAMAccountName", "dNSHostName", "distinguishedName", "objectSid", "primaryGroupID",
    "operatingSystem", "operatingSystemVersion", "operatingSystemServicePack", "userAccountControl",
    "description", "info", "lastLogon", "lastLogonTimestamp", "whenCreated", "sIDHistory",
    "msDS-AllowedToDelegateTo", "ms-Mcs-AdmPwdExpirationTime",
]
# ms-Mcs-AdmPwdExpirationTime only exists once the (legacy) LAPS schema
# extension has been installed on the DC — on a schema that never had it
# added (e.g. this lab), requesting it makes ldap3 raise LDAPAttributeError
# client-side (schema fetched via get_info=ALL) before the query is even
# sent, which previously aborted computer enumeration entirely.
_LAPS_ATTR = "ms-Mcs-AdmPwdExpirationTime"


class LdapComputersModule(Module):
    id = "enum.ldap.computers"
    phase = Phase.ENUM
    attack_ids = ("T1018",)
    summary = "Enumerate domain computer objects over LDAP"
    mirrors = "PowerView Get-DomainComputer"
    requires = ("LDAP_REACHABLE", "VALID_CREDENTIAL")
    produces = ("GRAPH_POPULATED",)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        client = LdapClient(target, ctx.auth).connect()
        try:
            try:
                results = client.search(COMPUTER_FILTER, attributes=ATTRS)
            except Exception as exc:
                if _LAPS_ATTR.lower() not in str(exc).lower():
                    raise
                results = client.search(
                    COMPUTER_FILTER, attributes=[a for a in ATTRS if a != _LAPS_ATTR]
                )
        finally:
            client.close()

        findings, nodes = [], []
        for r in results:
            name = r.attributes.get("dNSHostName") or r.attributes.get("sAMAccountName") or r.dn
            # DN-as-identity (see enum/ldap_users.py for why): matches what
            # enum.ldap.groups's `member` attribute lists for computer members.
            node = Node(
                id=r.dn,
                kind=NodeKind.COMPUTER,
                name=str(name),
                properties={k: v for k, v in r.attributes.items() if v},
            )
            nodes.append(node)
            ctx.graph.upsert_node(node)
            os_info = r.attributes.get("operatingSystem")
            notes = " | ".join(str(v) for v in (r.attributes.get("description"), r.attributes.get("info")) if v)
            extra = ", ".join(x for x in (str(os_info) if os_info else "", f"[{notes}]" if notes else "") if x)
            summary = f"computer: {name}" + (f"  ({extra})" if extra else "")
            findings.append(Finding(summary=summary, data=r.attributes))

        return ModuleResult(findings=findings, graph_mutations=nodes, raw=results)


default_registry.register(LdapComputersModule())
