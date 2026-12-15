"""enum.ldap.acl — collect AD DACLs and surface ACL-abuse edges into the
graph (DESIGN.md §5.6 "ACL abuse", §3.2). Mirrors BloodHound-python's ACL
collection pass; this is what makes `froot acl from/to --path` meaningful,
and what the `access.acl.set-password` / `access.acl.add-member` abuse
modules act on.

Scope note (Phase 0): only six rights are decoded — GenericAll, GenericWrite,
WriteDacl, WriteOwner, Owns, ForceChangePassword, and AddMember — since those
decode from the access mask alone (plus two well-known ObjectType GUIDs).
AllowedToDelegate and DCSync need separate userAccountControl / replication-
rights collection and are left for a later pass (they're already reserved in
model/graph.py's INTERESTING_RIGHTS). An ACE whose trustee SID doesn't
resolve to a user/group/computer collected in this same sweep is skipped
rather than recorded as an unreachable synthetic node — run `enum all` first
so the SID map is as complete as possible.
"""
from __future__ import annotations

from typing import Optional

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.model.graph import Edge
from froot.domains.ad.proto.ldap_client import LdapClient

try:
    from impacket import uuid as impacket_uuid
    from impacket.ldap import ldaptypes
except ImportError:  # pragma: no cover - exercised only when impacket is absent
    impacket_uuid = None
    ldaptypes = None

OBJECT_FILTER = "(|(objectClass=user)(objectClass=group))"  # computer is a subtype of user in AD's schema

# ACE types that grant (as opposed to deny/audit) access (DS 2.4.4.2/.4/.5/.9).
_ALLOW_ACE_TYPES = {0, 5, 9, 11}
_OBJECT_ACE_TYPES = {5, 6, 11, 12}  # these have an ObjectType field

_FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
_MEMBER_ATTR_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"  # also the "Self-Membership" validated write
_ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
_ADS_RIGHT_DS_WRITE_PROP = 0x00000020
_ADS_RIGHT_DS_SELF = 0x00000008

# impacket's ldaptypes.ACCESS_MASK.GENERIC_ALL/GENERIC_WRITE (0x10000000 /
# 0x40000000) are the SET_GENERIC_* bits — only meaningful when *writing* an
# ACE. Active Directory never stores them in a DACL: the directory service
# expands "Full Control" / "Write all properties" into the equivalent
# standard-rights + object-specific bits at creation time, so a real ACE's
# mask is 0x000F01FF / 0x00020028, never the literal generic bit. Checking
# `hasPriv(ldaptypes.ACCESS_MASK.GENERIC_ALL)` against real ACE data is
# therefore a near-permanent false negative — confirmed live: it silently
# dropped every GenericAll/GenericWrite edge in a real GOAD-lab collection
# (a domain admin with 48 group memberships showed 0 direct ACEs), while
# WriteDacl/WriteOwner stayed correct by coincidence (those two bits happen
# to be identical between the write-time and read-time constants). These are
# the read-time values BloodHound-python/badldap actually check for.
_GENERIC_ALL = 0x000F01FF
_GENERIC_WRITE = 0x00020028


def _decode_ace(ace_wrapper, target_is_group: bool) -> Optional[str]:
    if ace_wrapper["AceType"] not in _ALLOW_ACE_TYPES:
        return None
    if ace_wrapper["AceFlags"] & ldaptypes.ACE.INHERIT_ONLY_ACE:
        return None  # doesn't apply to this object, only propagates to children

    inner = ace_wrapper["Ace"]
    mask = inner["Mask"]

    if mask.hasPriv(_GENERIC_ALL):
        return "GenericAll"

    object_type = None
    if ace_wrapper["AceType"] in _OBJECT_ACE_TYPES and inner["ObjectType"]:
        object_type = impacket_uuid.bin_to_string(inner["ObjectType"]).lower()

    if mask.hasPriv(_ADS_RIGHT_DS_CONTROL_ACCESS):
        # A CONTROL_ACCESS ACE with no ObjectType restriction grants *every*
        # extended right at once ("All Extended Rights") — e.g. the default
        # ACE every admin-tier group holds on every computer object. Found
        # via live-lab testing: labeling that as ForceChangePassword
        # specifically produced hundreds of misleading edges (every admin
        # group "can reset every computer's password", technically true but
        # not what the ACE actually says). Only the GUID-restricted ACE
        # means specifically ForceChangePassword.
        if object_type == _FORCE_CHANGE_PASSWORD_GUID:
            return "ForceChangePassword"
        if object_type is None:
            return "AllExtendedRights"

    if (
        target_is_group
        and object_type == _MEMBER_ATTR_GUID
        and (mask.hasPriv(_ADS_RIGHT_DS_WRITE_PROP) or mask.hasPriv(_ADS_RIGHT_DS_SELF))
    ):
        return "AddMember"

    if mask.hasPriv(_GENERIC_WRITE):
        return "GenericWrite"
    if mask.hasPriv(ldaptypes.ACCESS_MASK.WRITE_DACL):
        return "WriteDacl"
    if mask.hasPriv(ldaptypes.ACCESS_MASK.WRITE_OWNER):
        return "WriteOwner"
    return None


class LdapAclModule(Module):
    id = "enum.ldap.acl"
    phase = Phase.ENUM
    attack_ids = ("T1222.001",)
    summary = "Collect AD DACLs and surface ACL-abuse edges (GenericAll/WriteDacl/.../ForceChangePassword/AddMember)"
    mirrors = "BloodHound-python ACL collection / PowerView Get-DomainObjectAcl"
    requires = ("LDAP_REACHABLE", "VALID_CREDENTIAL")
    produces = ("GRAPH_POPULATED",)

    def run(self, ctx: ModuleContext) -> ModuleResult:
        if ldaptypes is None:
            raise RuntimeError("impacket is required for ACL parsing")
        target = ctx.require_target()
        client = LdapClient(target, ctx.auth).connect()
        try:
            sid_to_dn, is_group_by_dn = self._build_sid_map(client)
            raw = client.search_security_descriptors(OBJECT_FILTER)
        finally:
            client.close()

        edges: list[Edge] = []
        for dn, _attrs, sd_bytes in raw:
            if not sd_bytes:
                continue
            sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=sd_bytes)
            is_group = is_group_by_dn.get(dn, False)

            owner_sid = sd["OwnerSid"].formatCanonical() if sd["OwnerSid"] else None
            owner_dn = sid_to_dn.get(owner_sid) if owner_sid else None
            if owner_dn and owner_dn != dn:
                edges.append(Edge(source=owner_dn, target=dn, kind="Owns", source_module=self.id))

            dacl = sd["Dacl"]
            for ace in (dacl.aces if dacl else []):
                kind = _decode_ace(ace, is_group)
                if not kind:
                    continue
                trustee_sid = ace["Ace"]["Sid"].formatCanonical()
                src_dn = sid_to_dn.get(trustee_sid)
                if not src_dn or src_dn == dn:
                    continue
                edges.append(Edge(source=src_dn, target=dn, kind=kind, source_module=self.id))

        for edge in edges:
            ctx.graph.upsert_edge(edge)

        by_kind: dict[str, int] = {}
        for e in edges:
            by_kind[e.kind] = by_kind.get(e.kind, 0) + 1
        findings = [Finding(summary=f"acl: {count} '{kind}' edge(s) collected") for kind, count in sorted(by_kind.items())]
        if not findings:
            findings.append(Finding(summary="acl: no interesting ACEs found"))

        return ModuleResult(findings=findings, graph_mutations=edges, raw=raw)

    @staticmethod
    def _build_sid_map(client: LdapClient) -> tuple[dict[str, str], dict[str, bool]]:
        """One cheap search to resolve trustee SIDs to DNs within this same
        sweep, and to know which target DNs are groups (for AddMember's
        ObjectType gate). Not read from the graph, so this module works
        standalone, not only after `enum all`."""
        results = client.search(OBJECT_FILTER, attributes=["objectSid", "distinguishedName", "objectClass"])
        sid_to_dn: dict[str, str] = {}
        is_group_by_dn: dict[str, bool] = {}
        for r in results:
            sid = r.attributes.get("objectSid")
            if sid:
                sid_to_dn[sid] = r.dn
            classes = {str(c).lower() for c in (r.attributes.get("objectClass") or [])}
            is_group_by_dn[r.dn] = "group" in classes
        return sid_to_dn, is_group_by_dn


default_registry.register(LdapAclModule())
