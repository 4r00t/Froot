"""Entrytype-aware, multi-right ACE decoder for the `enum collect-bloodhound`
one-sweep collector (froot/model/bloodhound_collect.py).

This is a faithful, line-for-line port of badldap's own ACL parser —
external/bloodhoundpy/acls.py's parse_binary_acl() — the function bloodyAD's
`get bloodhound` actually decodes every object's DACL with. It is
deliberately a separate module from froot/modules/enum/ldap_acl.py: that
module backs `froot acl from/to --path` and the ACL-abuse modules
(access.acl.*) against Froot's own persistent graph, only ever scans user
and group objects, and returns a single right per ACE. This decoder scans
every object type (including the domain root itself, which is the only
place DCSync's two extended rights ever appear) and can return SEVERAL
rights from one ACE, exactly as the real tool does — e.g. a single ACE
granting both WRITE_DACL and WRITE_OWNER bits yields both edges, not just
the first match.

GUIDs below are copied verbatim from the real tool's own source: the six
control-access/property GUIDs from badldap/external/bloodhoundpy/acls.py's
EXTRIGHTS_GUID_MAPPING, and ms-ds-key-credential-link/service-principal-name
from bloodyAD's own `additional_schema` fallback table in its `get
bloodhound` command (cli_modules/get.py) — never guessed.

The GENERIC_ALL/GENERIC_WRITE values below are the real read-time masks
(0x000F01FF / 0x00020028) that Active Directory actually stores in a DACL,
not impacket's ldaptypes.ACCESS_MASK.GENERIC_ALL/GENERIC_WRITE (0x10000000 /
0x40000000), which are write-only SET_GENERIC_* bits that (almost) never
appear in real ACE data — see froot/modules/enum/ldap_acl.py's _GENERIC_ALL
for the first time this exact bug was found and fixed, in the six-right
decoder; this module had the identical bug from the start and is fixed here
in the same pass.
"""
from __future__ import annotations

from typing import Optional

try:
    from impacket import uuid as impacket_uuid
    from impacket.ldap import ldaptypes
except ImportError:  # pragma: no cover - exercised only when impacket is absent
    impacket_uuid = None
    ldaptypes = None

# Real read-time masks (see module docstring) — never impacket's literal
# (write-only) SET_GENERIC_* constants.
_GENERIC_ALL = 0x000F01FF
_GENERIC_WRITE = 0x00020028
_WRITE_OWNER = 0x00080000
_WRITE_DACL = 0x00040000
_ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
_ADS_RIGHT_DS_WRITE_PROP = 0x00000020
_ADS_RIGHT_DS_SELF = 0x00000008

# badldap/external/bloodhoundpy/acls.py EXTRIGHTS_GUID_MAPPING
_GET_CHANGES_GUID = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
_GET_CHANGES_ALL_GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
_GET_CHANGES_FILTERED_GUID = "89e95b76-444d-4c62-991a-0facbeda640c"
_WRITE_MEMBER_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"
_FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
_ALLOWED_TO_ACT_GUID = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
_USER_ACCOUNT_RESTRICTIONS_GUID = "4c164200-20c0-11d0-a768-00aa006e0529"
# bloodyAD's own `additional_schema` fallback (cli_modules/get.py)
_KEY_CREDENTIAL_LINK_GUID = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
_SERVICE_PRINCIPAL_NAME_GUID = "f3a64788-5306-11d1-a9c5-0000f80367c1"

# ACE types this decoder understands (ACCESS_ALLOWED_ACE / _OBJECT_ACE) —
# deny/audit ACE types are never treated as a grant.
_ALLOW_ACE_TYPES = {0x00, 0x05}
_IGNORED_SIDS = {"S-1-3-0", "S-1-5-18", "S-1-5-10"}  # Creator Owner, Local System, Principal Self

ENTRYTYPES = {"user", "group", "computer", "domain", "gpo", "ou", "container"}


def decode_security_descriptor(sd_bytes: bytes, entrytype: str) -> tuple[Optional[str], list[tuple[str, str]]]:
    """Returns (owner_sid_or_None, [(trustee_sid, right_name), ...]) for one
    object's raw nTSecurityDescriptor bytes, decoded as the real tool would
    for an object of this `entrytype`."""
    if not sd_bytes:
        return None, []
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=sd_bytes)

    owner_sid = sd["OwnerSid"].formatCanonical() if sd["OwnerSid"] else None
    if owner_sid in _IGNORED_SIDS:
        owner_sid = None

    relations: list[tuple[str, str]] = []
    dacl = sd["Dacl"]
    for ace in dacl.aces if dacl else []:
        if ace["AceType"] not in _ALLOW_ACE_TYPES:
            continue
        inner = ace["Ace"]
        trustee_sid = inner["Sid"].formatCanonical()
        if trustee_sid in _IGNORED_SIDS:
            continue
        is_inherited = bool(ace["AceFlags"] & ldaptypes.ACE.INHERITED_ACE)
        if not is_inherited and (ace["AceFlags"] & ldaptypes.ACE.INHERIT_ONLY_ACE):
            continue  # set on this object only to propagate to children — doesn't apply here

        mask = inner["Mask"]["Mask"]
        if ace["AceType"] == 0x05:
            object_type = None
            # ACE_OBJECT_TYPE_PRESENT
            if inner["Flags"] & 0x01 and inner["ObjectType"]:
                object_type = impacket_uuid.bin_to_string(inner["ObjectType"]).lower()
            rights = _decode_object_ace(mask, object_type, entrytype, trustee_sid)
        else:
            rights = _decode_plain_ace(mask, entrytype, trustee_sid)
        relations.extend((trustee_sid, r) for r in rights)

    return owner_sid, relations


def _decode_object_ace(mask: int, object_type: Optional[str], entrytype: str, trustee_sid: str) -> list[str]:
    # Faithful port of acls.py lines 119-210 (ACCESS_ALLOWED_OBJECT_ACE
    # branch). The real tool's inherited-object-type-restriction check
    # (ace_applies(), which needs the forest schema's classSchema GUID map)
    # is intentionally not ported — this decoder doesn't fetch that map, so
    # an inherited, class-restricted ACE may occasionally be reported as
    # applying here even when AD itself would restrict it to a different
    # object class deeper in the subtree. That's a rare over-report, never a
    # missed edge.
    out: list[str] = []
    has_object_type = object_type is not None

    if mask & _GENERIC_ALL == _GENERIC_ALL or mask & _WRITE_DACL == _WRITE_DACL \
            or mask & _WRITE_OWNER == _WRITE_OWNER or mask & _GENERIC_WRITE == _GENERIC_WRITE:
        if mask & _GENERIC_ALL == _GENERIC_ALL:
            return ["GenericAll"]
        if mask & _GENERIC_WRITE == _GENERIC_WRITE:
            out.append("GenericWrite")
            if entrytype not in ("domain", "computer"):
                return out
        if mask & _WRITE_DACL == _WRITE_DACL:
            out.append("WriteDacl")
        if mask & _WRITE_OWNER == _WRITE_OWNER:
            out.append("WriteOwner")

    if mask & _ADS_RIGHT_DS_WRITE_PROP == _ADS_RIGHT_DS_WRITE_PROP:
        if entrytype in ("user", "group", "computer", "gpo") and not has_object_type:
            out.append("GenericWrite")
        if entrytype == "group" and object_type == _WRITE_MEMBER_GUID:
            out.append("AddMember")
        if entrytype == "computer" and object_type == _ALLOWED_TO_ACT_GUID:
            out.append("AddAllowedToAct")
        if entrytype == "computer" and object_type == _USER_ACCOUNT_RESTRICTIONS_GUID and not trustee_sid.endswith("-512"):
            out.append("WriteAccountRestrictions")
        if entrytype in ("user", "computer") and object_type == _KEY_CREDENTIAL_LINK_GUID:
            out.append("AddKeyCredentialLink")
        if entrytype == "user" and object_type == _SERVICE_PRINCIPAL_NAME_GUID:
            out.append("WriteSPN")
    elif mask & _ADS_RIGHT_DS_SELF == _ADS_RIGHT_DS_SELF:
        if entrytype == "group" and object_type == _WRITE_MEMBER_GUID:
            out.append("AddSelf")

    if mask & _ADS_RIGHT_DS_CONTROL_ACCESS == _ADS_RIGHT_DS_CONTROL_ACCESS:
        if entrytype in ("user", "domain") and not has_object_type:
            out.append("AllExtendedRights")
        if entrytype == "computer" and not has_object_type:
            out.append("AllExtendedRights")
        if entrytype == "domain" and object_type == _GET_CHANGES_GUID:
            out.append("GetChanges")
        if entrytype == "domain" and object_type == _GET_CHANGES_ALL_GUID:
            out.append("GetChangesAll")
        if entrytype == "domain" and object_type == _GET_CHANGES_FILTERED_GUID:
            out.append("GetChangesInFilteredSet")
        if entrytype == "user" and object_type == _FORCE_CHANGE_PASSWORD_GUID:
            out.append("ForceChangePassword")

    return out


def _decode_plain_ace(mask: int, entrytype: str, trustee_sid: str) -> list[str]:
    # Faithful port of acls.py lines 212-243 (ACCESS_ALLOWED_ACE branch).
    out: list[str] = []
    if mask & _GENERIC_ALL == _GENERIC_ALL:
        return ["GenericAll"]

    if mask & _ADS_RIGHT_DS_WRITE_PROP == _ADS_RIGHT_DS_WRITE_PROP and entrytype in ("user", "group", "computer", "gpo"):
        out.append("GenericWrite")

    if mask & _WRITE_OWNER == _WRITE_OWNER:
        out.append("WriteOwner")

    if entrytype in ("user", "domain") and mask & _ADS_RIGHT_DS_CONTROL_ACCESS == _ADS_RIGHT_DS_CONTROL_ACCESS:
        out.append("AllExtendedRights")
    if (
        entrytype == "computer"
        and mask & _ADS_RIGHT_DS_CONTROL_ACCESS == _ADS_RIGHT_DS_CONTROL_ACCESS
        and trustee_sid != "S-1-5-32-544"
        and not trustee_sid.endswith("-512")
    ):
        out.append("AllExtendedRights")

    if mask & _WRITE_DACL == _WRITE_DACL:
        out.append("WriteDacl")

    return out
