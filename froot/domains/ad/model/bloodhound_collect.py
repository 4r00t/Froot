"""The one-shot, single-pass collector `enum collect-bloodhound` uses.

Mirrors bloodyAD's own `get bloodhound` pipeline (badldap's
MSLDAPDump2Bloodhound): ONE LDAP search over the whole domain naming
context, attributes=* plus the raw nTSecurityDescriptor (via the
LDAP_SERVER_SD_FLAGS control), classifying every returned entry by its real
AD class (user/computer/group/gpo/ou/container/the domain root) and decoding
its ACL in the same pass — rather than Froot's older per-type enum modules
(enum.ldap.users/groups/computers/acl), which only ever scanned user and
group objects for ACLs. That scope gap was the root cause of two confirmed
bugs: DCSync (encoded as two extended-right ACEs that only ever exist on the
domain root's own security descriptor, which those modules never queried)
and the complete absence of OU/GPO/Container nodes.

Writes into a throwaway in-memory GraphStore — never the persistent
.froot/graph.db — using the same Node/Edge shapes the rest of Froot already
understands, so froot/model/bloodhound_export.py's builders need no
GraphStore-specific changes beyond the new OU/GPO/Container ones.
"""
from __future__ import annotations

from froot.domains.ad.model.bh_acl import decode_security_descriptor
from froot.model.graph import Edge, GraphStore, Node, NodeKind
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ldap_client import LdapClient

_GROUP_SAM_TYPES = {268435456, 268435457, 536870912, 536870913}
_USER_SAM_TYPE = 805306368
_COMPUTER_SAM_TYPE = 805306369
_TRUST_SAM_TYPE = 805306370

_KIND_BY_ENTRYTYPE = {
    "user": NodeKind.USER,
    "group": NodeKind.GROUP,
    "computer": NodeKind.COMPUTER,
    "domain": NodeKind.DOMAIN,
    "gpo": NodeKind.GPO,
    "ou": NodeKind.OU,
    "container": NodeKind.CONTAINER,
}


def _classify(dn: str, attrs: dict, domain_root_dn: str) -> str | None:
    """Mirrors badldap's resolve_entry() + create_msldapentry()'s dispatch:
    account-bearing objects (sAMAccountName present) are typed by
    sAMAccountType (falling back to objectClass when the type is odd —
    e.g. a deleted object that lost its sAMAccountType); everything else is
    typed by objectClass, with any unrecognized class (CN=System, builtin
    containers, lostAndFound, ...) falling into the same generic
    'container' bucket the real tool uses for "container, domain, base,
    trustaccount, or unknown"."""
    if dn.upper() == domain_root_dn.upper():
        return "domain"

    classes = {str(c).lower() for c in (attrs.get("objectClass") or [])}
    sam_account_name = attrs.get("sAMAccountName")
    if sam_account_name:
        sam_type = attrs.get("sAMAccountType")
        try:
            sam_type = int(sam_type) if sam_type is not None else None
        except (TypeError, ValueError):
            sam_type = None
        if sam_type in _GROUP_SAM_TYPES or "group" in classes:
            return "group"
        if sam_type == _COMPUTER_SAM_TYPE or "computer" in classes:
            return "computer"
        if sam_type == _TRUST_SAM_TYPE:
            return "user"  # badldap: "consider Trust accounts are users in BH for now"
        if sam_type == _USER_SAM_TYPE or "msds-groupmanagedserviceaccount" in classes \
                or "msds-managedserviceaccount" in classes or "person" in classes:
            return "user"
        return None  # unresolvable account-bearing weirdness — skip rather than guess

    if "organizationalunit" in classes:
        return "ou"
    if "grouppolicycontainer" in classes:
        return "gpo"
    return "container"


def collect(target: str, auth: AuthContext) -> GraphStore:
    client = LdapClient(target, auth).connect()
    try:
        domain_root_dn = client.base_dn
        rows = client.search_full()
    finally:
        client.close()

    graph = GraphStore(":memory:")

    sid_to_dn: dict[str, str] = {}
    for dn, attrs, _sd in rows:
        sid = attrs.get("objectSid")
        if sid:
            sid_to_dn[sid] = dn

    group_members: dict[str, list[str]] = {}
    gplink_by_dn: dict[str, str] = {}
    sd_by_dn: dict[str, tuple[str, bytes]] = {}

    for dn, attrs, sd_bytes in rows:
        entrytype = _classify(dn, attrs, domain_root_dn)
        if entrytype is None:
            continue
        name = attrs.get("sAMAccountName") or attrs.get("name") or dn
        props = {k: v for k, v in attrs.items() if v not in (None, [], "")}
        props.setdefault("distinguishedName", dn)
        graph.upsert_node(Node(id=dn, kind=_KIND_BY_ENTRYTYPE[entrytype], name=str(name), properties=props))
        sd_by_dn[dn] = (entrytype, sd_bytes)
        if entrytype == "group":
            group_members[dn] = attrs.get("member") or []
        if entrytype in ("domain", "ou"):
            gplink = attrs.get("gPLink")
            if gplink:
                gplink_by_dn[dn] = str(gplink)

    for dn, (entrytype, sd_bytes) in sd_by_dn.items():
        owner_sid, relations = decode_security_descriptor(sd_bytes, entrytype)
        if owner_sid:
            owner_dn = sid_to_dn.get(owner_sid)
            if owner_dn and owner_dn != dn:
                graph.upsert_edge(Edge(source=owner_dn, target=dn, kind="Owns", source_module="bloodhound_collect"))
        for trustee_sid, right in relations:
            src_dn = sid_to_dn.get(trustee_sid)
            if not src_dn or src_dn == dn:
                continue
            graph.upsert_edge(Edge(source=src_dn, target=dn, kind=right, source_module="bloodhound_collect"))

    for group_dn, member_dns in group_members.items():
        for member_dn in member_dns:
            graph.upsert_edge(
                Edge(source=member_dn, target=group_dn, kind="MemberOf", source_module="bloodhound_collect")
            )

    # Stash each domain/OU's raw gPLink for bloodhound_export.py to resolve
    # into a Links list once every GPO's own ObjectIdentifier is known (the
    # same deferred-resolution the real tool uses — it keeps '_gPLink' on
    # the entry dict and only parses it in a later post-processing pass).
    for dn, gplink in gplink_by_dn.items():
        node = graph.get_node(dn)
        if node:
            node.properties["_gPLink"] = gplink
            graph.upsert_node(node)

    return graph
