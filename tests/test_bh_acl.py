"""Tests for froot.domains.ad.model.bh_acl's entrytype-aware, multi-right ACE decoder —
the one `enum collect-bloodhound`'s one-sweep collector uses, which (unlike
enum.ldap.acl's six-right decoder, used by `froot acl from/to`) scans every
object type, including the domain root, and can return several rights from
a single ACE.

Fixtures are built and round-tripped through impacket's own
SR_SECURITY_DESCRIPTOR/ACL/ACE classes (getData()) rather than hand-built
byte strings, exercising the exact parsing path a real security descriptor
goes through.
"""
from impacket import uuid as impacket_uuid
from impacket.ldap import ldaptypes

from froot.domains.ad.model.bh_acl import (
    _ALLOWED_TO_ACT_GUID,
    _FORCE_CHANGE_PASSWORD_GUID,
    _GENERIC_ALL,
    _GET_CHANGES_ALL_GUID,
    _GET_CHANGES_GUID,
    _KEY_CREDENTIAL_LINK_GUID,
    _SERVICE_PRINCIPAL_NAME_GUID,
    _USER_ACCOUNT_RESTRICTIONS_GUID,
    _WRITE_MEMBER_GUID,
    decode_security_descriptor,
)

OWNER_SID = "S-1-5-21-1-1-1-1004"
TRUSTEE = "S-1-5-21-1-1-1-1001"
TRUSTEE_2 = "S-1-5-21-1-1-1-1002"


def _sid(canon: str) -> ldaptypes.LDAP_SID:
    s = ldaptypes.LDAP_SID()
    s.fromCanonical(canon)
    return s


def _plain_ace(mask_value: int, sid_canon: str, flags: int = 0x00) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
    ace["AceFlags"] = flags
    body = ldaptypes.ACCESS_ALLOWED_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = mask_value
    body["Mask"] = mask
    body["Sid"] = _sid(sid_canon)
    ace["Ace"] = body
    return ace


def _object_ace(mask_value: int, guid: str, sid_canon: str, flags: int = 0x00) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
    ace["AceFlags"] = flags
    body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = mask_value
    body["Mask"] = mask
    body["Flags"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
    body["ObjectType"] = impacket_uuid.string_to_bin(guid)
    body["InheritedObjectType"] = b""
    body["Sid"] = _sid(sid_canon)
    ace["Ace"] = body
    return ace


def _sd_bytes(owner: str, aces: list) -> bytes:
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
    sd["OwnerSid"] = _sid(owner)
    sd["GroupSid"] = b""
    sd["Sacl"] = b""
    return sd.getData()


def test_owner_is_reported_as_owns():
    owner_sid, relations = decode_security_descriptor(_sd_bytes(OWNER_SID, []), "user")
    assert owner_sid == OWNER_SID
    assert relations == []


def test_generic_all_decodes_regardless_of_entrytype():
    """Regression test: a real AD "Full Control" ACE carries the expanded
    mask 0x000F01FF, never impacket's literal (write-only) GENERIC_ALL bit
    0x10000000 — the exact bug already found and fixed in
    enum.ldap.acl._GENERIC_ALL, present here from the start and fixed in the
    same pass. This decoder additionally confirmed the user-visible symptom:
    a domain admin showed zero direct ACEs across a real GOAD-lab export."""
    _, relations = decode_security_descriptor(_sd_bytes(OWNER_SID, [_plain_ace(_GENERIC_ALL, TRUSTEE)]), "computer")
    assert (TRUSTEE, "GenericAll") in relations


def test_dcsync_rights_only_decode_on_domain_entrytype_and_both_edges_appear():
    """DCSync is two extended-right ACEs that only ever exist on the
    *domain root's* own security descriptor — the root cause this decoder
    exists to fix: enum.ldap.acl never even scanned that object."""
    sd = _sd_bytes(OWNER_SID, [
        _object_ace(0x100, _GET_CHANGES_GUID, TRUSTEE),
        _object_ace(0x100, _GET_CHANGES_ALL_GUID, TRUSTEE),
    ])
    _, relations = decode_security_descriptor(sd, "domain")
    assert (TRUSTEE, "GetChanges") in relations
    assert (TRUSTEE, "GetChangesAll") in relations

    # The same ACEs on a user object (not the domain) must decode to nothing
    # DCSync-related — these rights are domain-root-only.
    _, relations_on_user = decode_security_descriptor(sd, "user")
    assert "GetChanges" not in [r for _, r in relations_on_user]
    assert "GetChangesAll" not in [r for _, r in relations_on_user]


def test_add_member_decodes_only_for_group_entrytype():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x20, _WRITE_MEMBER_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "group")
    assert (TRUSTEE, "AddMember") in relations
    _, relations_computer = decode_security_descriptor(sd, "computer")
    assert relations_computer == []


def test_add_allowed_to_act_decodes_only_for_computer_entrytype():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x20, _ALLOWED_TO_ACT_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "computer")
    assert (TRUSTEE, "AddAllowedToAct") in relations


def test_write_account_restrictions_excludes_domain_admins_rid():
    """Real tool's own exclusion: a trustee SID ending -512 (Domain Admins)
    already has more than enough rights, so it's never reported here."""
    sd_normal = _sd_bytes(OWNER_SID, [_object_ace(0x20, _USER_ACCOUNT_RESTRICTIONS_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd_normal, "computer")
    assert (TRUSTEE, "WriteAccountRestrictions") in relations

    da_sid = "S-1-5-21-1-1-1-512"
    sd_da = _sd_bytes(OWNER_SID, [_object_ace(0x20, _USER_ACCOUNT_RESTRICTIONS_GUID, da_sid)])
    _, relations_da = decode_security_descriptor(sd_da, "computer")
    assert relations_da == []


def test_add_key_credential_link_decodes_for_user_and_computer():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x20, _KEY_CREDENTIAL_LINK_GUID, TRUSTEE)])
    assert (TRUSTEE, "AddKeyCredentialLink") in decode_security_descriptor(sd, "user")[1]
    assert (TRUSTEE, "AddKeyCredentialLink") in decode_security_descriptor(sd, "computer")[1]


def test_write_spn_decodes_only_for_user_entrytype():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x20, _SERVICE_PRINCIPAL_NAME_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "user")
    assert (TRUSTEE, "WriteSPN") in relations


def test_add_self_decodes_from_self_right_with_member_guid():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x08, _WRITE_MEMBER_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "group")
    assert (TRUSTEE, "AddSelf") in relations


def test_force_change_password_decodes_only_for_user_entrytype():
    sd = _sd_bytes(OWNER_SID, [_object_ace(0x100, _FORCE_CHANGE_PASSWORD_GUID, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "user")
    assert (TRUSTEE, "ForceChangePassword") in relations
    assert decode_security_descriptor(sd, "computer")[1] == []


def test_control_access_without_object_type_is_all_extended_rights():
    sd = _sd_bytes(OWNER_SID, [_plain_ace(0x100, TRUSTEE)])
    assert (TRUSTEE, "AllExtendedRights") in decode_security_descriptor(sd, "user")[1]
    assert (TRUSTEE, "AllExtendedRights") in decode_security_descriptor(sd, "domain")[1]
    assert (TRUSTEE, "AllExtendedRights") in decode_security_descriptor(sd, "computer")[1]
    assert decode_security_descriptor(sd, "group")[1] == []


def test_multiple_rights_from_a_single_ace_are_all_reported():
    """A single ACE can satisfy several bits at once (e.g. WriteDacl +
    WriteOwner together) — the real tool emits a relation per bit, not just
    the first match, and this decoder must too."""
    sd = _sd_bytes(OWNER_SID, [_plain_ace(0x00040000 | 0x00080000, TRUSTEE)])
    _, relations = decode_security_descriptor(sd, "user")
    assert (TRUSTEE, "WriteDacl") in relations
    assert (TRUSTEE, "WriteOwner") in relations


def test_inherit_only_ace_is_skipped():
    ace = _plain_ace(_GENERIC_ALL, TRUSTEE, flags=ldaptypes.ACE.INHERIT_ONLY_ACE)
    _, relations = decode_security_descriptor(_sd_bytes(OWNER_SID, [ace]), "user")
    assert relations == []


def test_deny_ace_type_is_never_treated_as_a_grant():
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_DENIED_ACE.ACE_TYPE
    ace["AceFlags"] = 0x00
    body = ldaptypes.ACCESS_DENIED_ACE()
    mask = ldaptypes.ACCESS_MASK()
    mask["Mask"] = _GENERIC_ALL
    body["Mask"] = mask
    body["Sid"] = _sid(TRUSTEE)
    ace["Ace"] = body
    _, relations = decode_security_descriptor(_sd_bytes(OWNER_SID, [ace]), "user")
    assert relations == []


def test_ignored_well_known_sids_produce_no_owns_or_relations():
    sd = _sd_bytes("S-1-5-18", [_plain_ace(_GENERIC_ALL, "S-1-3-0")])
    owner_sid, relations = decode_security_descriptor(sd, "user")
    assert owner_sid is None
    assert relations == []


def test_empty_security_descriptor_bytes_is_a_no_op():
    assert decode_security_descriptor(b"", "user") == (None, [])
