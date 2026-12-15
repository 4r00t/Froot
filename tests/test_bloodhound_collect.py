"""Tests for froot.domains.ad.model.bloodhound_collect's one-sweep collector: a single
generic LDAP search over the whole domain NC, classifying every returned
entry by its real AD class and decoding its ACL in the same pass — mirrors
bloodyAD's own `get bloodhound` pipeline, unlike Froot's older per-type enum
modules (enum.ldap.users/groups/computers/acl), which only scanned user and
group objects for ACLs.
"""
from unittest.mock import patch

from impacket import uuid as impacket_uuid
from impacket.ldap import ldaptypes

from froot.domains.ad.model.bloodhound_collect import collect
from froot.model.graph import NodeKind
from froot.domains.ad.proto.auth import AuthContext

DOMAIN_ROOT_DN = "DC=lab,DC=local"
USER_DN = "CN=victim,DC=lab,DC=local"
GROUP_DN = "CN=Domain Admins,CN=Users,DC=lab,DC=local"
COMPUTER_DN = "CN=DC01,OU=Domain Controllers,DC=lab,DC=local"
OU_DN = "OU=Sales,DC=lab,DC=local"
GPO_DN = "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=local"
CONTAINER_DN = "CN=Users,DC=lab,DC=local"

ATTACKER_SID = "S-1-5-21-1-1-1-2000"
USER_SID = "S-1-5-21-1-1-1-2001"
GROUP_SID = "S-1-5-21-1-1-1-512"
COMPUTER_SID = "S-1-5-21-1-1-1-3000"
DOMAIN_SID = "S-1-5-21-1-1-1"

_GET_CHANGES_GUID = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
_GET_CHANGES_ALL_GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


def _sid(canon: str) -> ldaptypes.LDAP_SID:
    s = ldaptypes.LDAP_SID()
    s.fromCanonical(canon)
    return s


def _object_ace(mask_value: int, guid: str, sid_canon: str) -> ldaptypes.ACE:
    ace = ldaptypes.ACE()
    ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
    ace["AceFlags"] = 0x00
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


def _rows():
    domain_sd = _sd_bytes(GROUP_SID, [_object_ace(0x100, _GET_CHANGES_GUID, ATTACKER_SID),
                                       _object_ace(0x100, _GET_CHANGES_ALL_GUID, ATTACKER_SID)])
    return [
        (DOMAIN_ROOT_DN, {"objectClass": ["top", "domain", "domainDNS"], "distinguishedName": DOMAIN_ROOT_DN,
                           "whenCreated": None}, domain_sd),
        (USER_DN, {"sAMAccountName": "victim", "sAMAccountType": 805306368, "objectClass": ["top", "person", "user"],
                    "objectSid": USER_SID, "distinguishedName": USER_DN}, b""),
        ("CN=attacker," + DOMAIN_ROOT_DN, {"sAMAccountName": "attacker", "sAMAccountType": 805306368,
                                           "objectClass": ["top", "person", "user"], "objectSid": ATTACKER_SID,
                                           "distinguishedName": "CN=attacker," + DOMAIN_ROOT_DN}, b""),
        (GROUP_DN, {"sAMAccountName": "Domain Admins", "sAMAccountType": 268435456,
                     "objectClass": ["top", "group"], "objectSid": GROUP_SID, "distinguishedName": GROUP_DN,
                     "member": [USER_DN]}, b""),
        (COMPUTER_DN, {"sAMAccountName": "DC01$", "sAMAccountType": 805306369,
                        "objectClass": ["top", "person", "user", "computer"], "objectSid": COMPUTER_SID,
                        "distinguishedName": COMPUTER_DN}, b""),
        (OU_DN, {"objectClass": ["top", "organizationalUnit"], "name": "Sales", "distinguishedName": OU_DN,
                 "objectGUID": "aaaaaaaa-0000-0000-0000-000000000001",
                 "gPLink": f"[LDAP://{GPO_DN};0]"}, b""),
        (GPO_DN, {"objectClass": ["top", "groupPolicyContainer"], "displayName": "Default Domain Policy",
                   "distinguishedName": GPO_DN, "objectGUID": "31b2f340-016d-11d2-945f-00c04fb984f9",
                   "gPCFileSysPath": r"\\lab.local\sysvol\lab.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}"}, b""),
        (CONTAINER_DN, {"objectClass": ["top", "container"], "name": "Users", "distinguishedName": CONTAINER_DN,
                         "objectGUID": "bbbbbbbb-0000-0000-0000-000000000001"}, b""),
    ]


def test_one_sweep_classifies_every_object_type():
    with patch("froot.domains.ad.model.bloodhound_collect.LdapClient") as mock_cls:
        conn = mock_cls.return_value.connect.return_value
        conn.base_dn = DOMAIN_ROOT_DN
        conn.search_full.return_value = _rows()
        graph = collect("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))

    assert len(graph.all_nodes(NodeKind.DOMAIN)) == 1
    assert len(graph.all_nodes(NodeKind.USER)) == 2
    assert len(graph.all_nodes(NodeKind.GROUP)) == 1
    assert len(graph.all_nodes(NodeKind.COMPUTER)) == 1
    assert len(graph.all_nodes(NodeKind.OU)) == 1
    assert len(graph.all_nodes(NodeKind.GPO)) == 1
    assert len(graph.all_nodes(NodeKind.CONTAINER)) == 1


def test_dcsync_edges_land_on_the_domain_root_not_elsewhere():
    """The regression this collector exists to fix: DCSync's two extended
    rights only ever appear on the domain root's own security descriptor,
    which the older per-type enum modules never queried at all."""
    with patch("froot.domains.ad.model.bloodhound_collect.LdapClient") as mock_cls:
        conn = mock_cls.return_value.connect.return_value
        conn.base_dn = DOMAIN_ROOT_DN
        conn.search_full.return_value = _rows()
        graph = collect("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))

    edges = graph.edges_to(DOMAIN_ROOT_DN)
    kinds = {(e.source, e.kind) for e in edges}
    assert ("CN=attacker," + DOMAIN_ROOT_DN, "GetChanges") in kinds
    assert ("CN=attacker," + DOMAIN_ROOT_DN, "GetChangesAll") in kinds


def test_group_membership_resolves_to_memberof_edge():
    with patch("froot.domains.ad.model.bloodhound_collect.LdapClient") as mock_cls:
        conn = mock_cls.return_value.connect.return_value
        conn.base_dn = DOMAIN_ROOT_DN
        conn.search_full.return_value = _rows()
        graph = collect("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))

    edges = graph.edges_to(GROUP_DN, rights={"MemberOf"})
    assert any(e.source == USER_DN and e.kind == "MemberOf" for e in edges)


def test_gplink_is_stashed_on_the_ou_node_for_later_link_resolution():
    with patch("froot.domains.ad.model.bloodhound_collect.LdapClient") as mock_cls:
        conn = mock_cls.return_value.connect.return_value
        conn.base_dn = DOMAIN_ROOT_DN
        conn.search_full.return_value = _rows()
        graph = collect("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))

    ou_node = graph.get_node(OU_DN)
    assert ou_node.properties.get("_gPLink") == f"[LDAP://{GPO_DN};0]"
