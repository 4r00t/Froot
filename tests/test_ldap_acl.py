"""Tests for enum.ldap.acl's ACE decoding and end-to-end graph population.

ACE fixtures are built and round-tripped through impacket's own
ldaptypes.ACL/ACE classes (getData() -> ACL(data=...)) rather than hand-built
byte strings, so these tests exercise the exact parsing path a real AD
security descriptor goes through, not a simplified stand-in for it.
"""
from unittest.mock import patch

from impacket import uuid as impacket_uuid
from impacket.ldap import ldaptypes

from froot.core.module import ModuleContext
from froot.model.graph import GraphStore
from froot.domains.ad.modules.enum.ldap_acl import _GENERIC_ALL, LdapAclModule, _decode_ace
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ldap_client import LdapSearchResult

USER_DN = "CN=victim,DC=lab,DC=local"
GROUP_DN = "CN=Domain Admins,DC=lab,DC=local"

TRUSTEE_GENERIC_ALL = "S-1-5-21-1-1-1-1001"
TRUSTEE_FORCE_PW = "S-1-5-21-1-1-1-1002"
TRUSTEE_ADD_MEMBER = "S-1-5-21-1-1-1-1003"
OWNER_SID = "S-1-5-21-1-1-1-1004"

_FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
_MEMBER_ATTR_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"


def _sid(canon: str) -> ldaptypes.LDAP_SID:
    sid = ldaptypes.LDAP_SID()
    sid.fromCanonical(canon)
    return sid


def _allowed_ace(mask_value: int, sid_canon: str) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_ALLOWED_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = mask_value
    body["Mask"] = mask
    body["Sid"] = _sid(sid_canon)
    ace["Ace"] = body
    return ace


def _allowed_object_ace(mask_value: int, object_type_guid: str, sid_canon: str) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = mask_value
    body["Mask"] = mask
    body["Flags"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
    body["ObjectType"] = impacket_uuid.string_to_bin(object_type_guid)
    body["InheritedObjectType"] = b""
    body["Sid"] = _sid(sid_canon)
    ace["Ace"] = body
    return ace


def _roundtrip_acl(aces: list) -> ldaptypes.ACL:
    acl = ldaptypes.ACL()
    acl["AclRevision"] = 4
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    acl.aces = aces
    return ldaptypes.ACL(data=acl.getData())


def test_generic_all_ace_decodes_regardless_of_target_kind():
    """Regression test: a real AD "Full Control" ACE carries the expanded
    mask 0x000F01FF, never impacket's literal (write-only) GENERIC_ALL bit
    0x10000000 — checking for that bit against real ACE data is a permanent
    false negative, confirmed live (a domain admin showed 0 direct ACEs
    across a real GOAD-lab collection)."""
    acl = _roundtrip_acl([_allowed_ace(_GENERIC_ALL, TRUSTEE_GENERIC_ALL)])
    assert _decode_ace(acl.aces[0], target_is_group=False) == "GenericAll"


def test_impackets_literal_generic_all_bit_is_not_mistaken_for_full_control():
    """The write-only SET_GENERIC_ALL bit (0x10000000) never appears in a
    real ACE's mask — a stray ACE carrying only that bit (no real rights)
    must not decode as GenericAll."""
    acl = _roundtrip_acl([_allowed_ace(ldaptypes.ACCESS_MASK.GENERIC_ALL, TRUSTEE_GENERIC_ALL)])
    assert _decode_ace(acl.aces[0], target_is_group=False) is None


def test_force_change_password_extended_right_decodes():
    acl = _roundtrip_acl([_allowed_object_ace(0x00000100, _FORCE_CHANGE_PASSWORD_GUID, TRUSTEE_FORCE_PW)])
    assert _decode_ace(acl.aces[0], target_is_group=False) == "ForceChangePassword"


def test_control_access_without_object_type_is_all_extended_rights_not_force_change_password():
    """Regression test: a plain (non-object) ACE granting CONTROL_ACCESS
    with no ObjectType restriction grants every extended right at once (the
    default ACE admin-tier groups hold on every computer object) — it must
    not be mislabeled as the specific ForceChangePassword right. Found via
    live-lab testing: this bug produced 262 misleading ForceChangePassword
    edges from Domain Admins/Enterprise Admins/Administrators onto every
    computer object."""
    acl = _roundtrip_acl([_allowed_ace(0x00000100, TRUSTEE_GENERIC_ALL)])
    assert _decode_ace(acl.aces[0], target_is_group=False) == "AllExtendedRights"


def test_add_member_decodes_only_when_target_is_a_group():
    acl = _roundtrip_acl([_allowed_object_ace(0x00000020, _MEMBER_ATTR_GUID, TRUSTEE_ADD_MEMBER)])
    assert _decode_ace(acl.aces[0], target_is_group=True) == "AddMember"
    assert _decode_ace(acl.aces[0], target_is_group=False) is None


def test_inherit_only_ace_is_skipped():
    ace = _allowed_ace(_GENERIC_ALL, TRUSTEE_GENERIC_ALL)
    ace["AceFlags"] = ldaptypes.ACE.INHERIT_ONLY_ACE
    acl = _roundtrip_acl([ace])
    assert _decode_ace(acl.aces[0], target_is_group=False) is None


def test_deny_ace_is_never_treated_as_a_grant():
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_DENIED_ACE.ACE_TYPE
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_DENIED_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = _GENERIC_ALL
    body["Mask"] = mask
    body["Sid"] = _sid(TRUSTEE_GENERIC_ALL)
    ace["Ace"] = body
    acl = _roundtrip_acl([ace])
    assert _decode_ace(acl.aces[0], target_is_group=False) is None


def _make_sd_bytes(owner_sid: str, aces: list) -> bytes:
    acl = ldaptypes.ACL()
    acl["AclRevision"] = 4
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    acl.aces = aces

    sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 0
    sd["Dacl"] = acl
    sd["OwnerSid"] = _sid(owner_sid)
    sd["GroupSid"] = b""
    sd["Sacl"] = b""
    return sd.getData()


def test_run_populates_graph_with_owns_and_abuse_edges_end_to_end():
    """Mocks only the LDAP wire client (as test_enum_graph_integration.py
    does), runs the real module, and asserts the graph it produces is
    actually queryable the way `acl from`/`acl to` would query it."""
    graph = GraphStore(":memory:")
    ctx = ModuleContext(
        targets=["dc01"], params={}, auth=AuthContext(username="op", domain="lab.local", password="x"),
        store=None, graph=graph, audit=None, scope=None, engagement_id="E", operator="tester",
    )

    sid_map_results = [
        LdapSearchResult(dn=USER_DN, attributes={"objectSid": "S-1-5-21-1-1-1-2000", "objectClass": ["top", "person", "user"]}),
        LdapSearchResult(dn=GROUP_DN, attributes={"objectSid": "S-1-5-21-1-1-1-2001", "objectClass": ["top", "group"]}),
        LdapSearchResult(dn="CN=attacker,DC=lab,DC=local", attributes={"objectSid": TRUSTEE_GENERIC_ALL, "objectClass": ["top", "user"]}),
        LdapSearchResult(dn="CN=owner,DC=lab,DC=local", attributes={"objectSid": OWNER_SID, "objectClass": ["top", "user"]}),
        LdapSearchResult(dn="CN=joiner,DC=lab,DC=local", attributes={"objectSid": TRUSTEE_ADD_MEMBER, "objectClass": ["top", "user"]}),
    ]

    user_sd = _make_sd_bytes(OWNER_SID, [_allowed_ace(_GENERIC_ALL, TRUSTEE_GENERIC_ALL)])
    group_sd = _make_sd_bytes(OWNER_SID, [_allowed_object_ace(0x00000020, _MEMBER_ATTR_GUID, TRUSTEE_ADD_MEMBER)])
    sd_results = [(USER_DN, {}, user_sd), (GROUP_DN, {}, group_sd)]

    with patch("froot.domains.ad.modules.enum.ldap_acl.LdapClient") as mock_client_cls:
        mock_conn = mock_client_cls.return_value.connect.return_value
        mock_conn.search.return_value = sid_map_results
        mock_conn.search_security_descriptors.return_value = sd_results
        LdapAclModule().run(ctx)

    edges_on_user = graph.edges_to(USER_DN)
    kinds = {(e.source, e.kind) for e in edges_on_user}
    assert ("CN=attacker,DC=lab,DC=local", "GenericAll") in kinds
    assert ("CN=owner,DC=lab,DC=local", "Owns") in kinds

    edges_on_group = graph.edges_to(GROUP_DN)
    group_kinds = {(e.source, e.kind) for e in edges_on_group}
    assert ("CN=joiner,DC=lab,DC=local", "AddMember") in group_kinds
