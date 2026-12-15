import json
import zipfile

from froot.domains.ad.model.bloodhound_export import build_bloodhound_export, write_bloodhound_zip
from froot.model.graph import Edge, GraphStore, Node, NodeKind

DOMAIN = "lab.local"
DOMAIN_SID_PREFIX = "S-1-5-21-1-1-1"


def _graph() -> GraphStore:
    g = GraphStore(":memory:")
    g.upsert_node(Node(
        id="CN=victim,DC=lab,DC=local", kind=NodeKind.USER, name="victim",
        properties={"objectSid": f"{DOMAIN_SID_PREFIX}-2000", "sAMAccountName": "victim",
                    "distinguishedName": "CN=victim,DC=lab,DC=local", "userAccountControl": 512,
                    "primaryGroupID": 513},
    ))
    g.upsert_node(Node(
        id="CN=attacker,DC=lab,DC=local", kind=NodeKind.USER, name="attacker",
        properties={"objectSid": f"{DOMAIN_SID_PREFIX}-2001", "sAMAccountName": "attacker",
                    "userAccountControl": 512},
    ))
    g.upsert_node(Node(
        id="CN=Domain Admins,DC=lab,DC=local", kind=NodeKind.GROUP, name="Domain Admins",
        properties={"objectSid": f"{DOMAIN_SID_PREFIX}-512", "sAMAccountName": "Domain Admins",
                    "member": ["CN=victim,DC=lab,DC=local"]},
    ))
    g.upsert_node(Node(
        id="CN=DC01,DC=lab,DC=local", kind=NodeKind.COMPUTER, name="DC01",
        properties={"objectSid": f"{DOMAIN_SID_PREFIX}-3000", "sAMAccountName": "DC01$",
                    "dNSHostName": "dc01.lab.local", "operatingSystem": "Windows Server 2022",
                    "primaryGroupID": 515},
    ))
    g.upsert_edge(Edge(source="CN=attacker,DC=lab,DC=local", target="CN=victim,DC=lab,DC=local", kind="GenericAll"))
    g.upsert_node(Node(
        id="DC=lab,DC=local", kind=NodeKind.DOMAIN, name="lab.local",
        properties={"distinguishedName": "DC=lab,DC=local", "whenCreated": 1000,
                    "_gPLink": "[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},DC=lab,DC=local;0]"},
    ))
    g.upsert_node(Node(
        id="OU=Sales,DC=lab,DC=local", kind=NodeKind.OU, name="Sales",
        properties={"objectGUID": "aaaaaaaa-0000-0000-0000-000000000001",
                    "distinguishedName": "OU=Sales,DC=lab,DC=local", "name": "Sales"},
    ))
    g.upsert_node(Node(
        id="CN={31B2F340-016D-11D2-945F-00C04FB984F9},DC=lab,DC=local",
        kind=NodeKind.GPO, name="Default Domain Policy",
        properties={"objectGUID": "31b2f340-016d-11d2-945f-00c04fb984f9",
                    "distinguishedName": "CN={31B2F340-016D-11D2-945F-00C04FB984F9},DC=lab,DC=local",
                    "displayName": "Default Domain Policy"},
    ))
    g.upsert_node(Node(
        id="CN=Users,DC=lab,DC=local", kind=NodeKind.CONTAINER, name="Users",
        properties={"objectGUID": "bbbbbbbb-0000-0000-0000-000000000001",
                    "distinguishedName": "CN=Users,DC=lab,DC=local", "name": "Users"},
    ))
    g.upsert_edge(Edge(source="CN=attacker,DC=lab,DC=local", target="DC=lab,DC=local", kind="GetChanges"))
    g.upsert_edge(Edge(source="CN=attacker,DC=lab,DC=local", target="DC=lab,DC=local", kind="GetChangesAll"))
    return g


def test_export_shapes_match_bloodhound_ingest_schema():
    export = build_bloodhound_export(_graph(), DOMAIN)
    assert set(export) == {"users", "groups", "computers", "domains", "gpos", "ous", "containers"}
    for payload in export.values():
        assert "data" in payload and "meta" in payload
        assert payload["meta"]["count"] == len(payload["data"])


def test_dcsync_extended_rights_appear_as_aces_on_the_domain_object():
    """Regression test: DCSync's two extended rights (GetChanges,
    GetChangesAll) only ever exist on the domain root's own security
    descriptor — the real tool exports them as ordinary Aces on the Domain
    object (BloodHound CE's own analysis computes DCSync-capability from the
    pair at query time), not as a synthesized "DCSync" edge."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    domain_aces = export["domains"]["data"][0]["Aces"]
    right_names = {a["RightName"] for a in domain_aces if a["PrincipalSID"] == f"{DOMAIN_SID_PREFIX}-2001"}
    assert {"GetChanges", "GetChangesAll"}.issubset(right_names)


def test_ou_gpo_and_container_use_objectguid_as_object_identifier():
    export = build_bloodhound_export(_graph(), DOMAIN)
    ou = export["ous"]["data"][0]
    gpo = export["gpos"]["data"][0]
    container = export["containers"]["data"][0]
    assert ou["ObjectIdentifier"] == "AAAAAAAA-0000-0000-0000-000000000001"
    assert gpo["ObjectIdentifier"] == "31B2F340-016D-11D2-945F-00C04FB984F9"
    assert container["ObjectIdentifier"] == "BBBBBBBB-0000-0000-0000-000000000001"


def test_gpo_name_uses_displayname_not_samaccountname():
    export = build_bloodhound_export(_graph(), DOMAIN)
    gpo = export["gpos"]["data"][0]
    assert gpo["Properties"]["name"] == "DEFAULT DOMAIN POLICY@LAB.LOCAL"


def test_container_name_is_plain_with_no_domain_suffix():
    """Regression test: every other type's 'name' is '<X>@<DOMAIN>' —
    Container is the one exception in the real schema (just the plain RDN,
    no suffix, no uppercasing)."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    container = export["containers"]["data"][0]
    assert container["Properties"]["name"] == "Users"


def test_domain_links_resolve_gplink_to_the_gpos_objectidentifier():
    export = build_bloodhound_export(_graph(), DOMAIN)
    domain = export["domains"]["data"][0]
    assert domain["Links"] == [{"IsEnforced": False, "GUID": "31B2F340-016D-11D2-945F-00C04FB984F9"}]


def test_child_objects_computed_from_immediate_dn_parent():
    """The OU and the GPO are both direct children of the domain root in
    the fixture graph — ChildObjects must list them (and only them, not the
    container, which lives at the same DN depth but isn't a leaf under the
    OU itself)."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    domain_children = {c["ObjectIdentifier"] for c in export["domains"]["data"][0]["ChildObjects"]}
    assert "AAAAAAAA-0000-0000-0000-000000000001" in domain_children
    assert "BBBBBBBB-0000-0000-0000-000000000001" in domain_children


def test_every_object_type_has_the_required_isaclprotected_key():
    """Regression test: an earlier version of this exporter removed
    IsACLProtected entirely (wrongly inferring from bloodhound-python's
    LEGACY schema that it didn't belong), which is the real bug that left
    BloodHound CE's DB Stats page reporting Computers: 0 / Domains: 0 in
    live-lab testing — badldap's actual to_bh() methods all include it."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    for type_name in ("users", "groups", "computers", "domains"):
        for obj in export[type_name]["data"]:
            assert "IsACLProtected" in obj, type_name


def test_computer_has_dumpsmsapassword_key():
    """Regression test: computers were missing this entirely-absent
    required key before."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    dc = export["computers"]["data"][0]
    assert dc["DumpSMSAPassword"] == []


def test_primary_group_sid_is_computed_not_null():
    export = build_bloodhound_export(_graph(), DOMAIN)
    victim = next(u for u in export["users"]["data"] if u["ObjectIdentifier"] == f"{DOMAIN_SID_PREFIX}-2000")
    assert victim["PrimaryGroupSID"] == f"{DOMAIN_SID_PREFIX}-513"
    dc = export["computers"]["data"][0]
    assert dc["PrimaryGroupSID"] == f"{DOMAIN_SID_PREFIX}-515"


def test_primary_group_sid_is_never_null_even_without_primarygroupid():
    """Regression test: a user missing the primaryGroupID attribute (e.g.
    `attacker` in the fixture graph, which has no primaryGroupID property)
    used to make PrimaryGroupSID resolve to Python None / JSON null. The
    real tool's schema has no nullable variant of this field — a single
    null among 17 users was enough to fail the whole users.json file
    server-side with "incompatible collector" in live-lab testing, even
    though the other 16 records were well-formed."""
    export = build_bloodhound_export(_graph(), DOMAIN)
    for type_name in ("users", "computers"):
        for obj in export[type_name]["data"]:
            assert isinstance(obj["PrimaryGroupSID"], str)
            assert obj["PrimaryGroupSID"] is not None


def test_user_aces_carry_the_collected_acl_edge():
    export = build_bloodhound_export(_graph(), DOMAIN)
    victim = next(u for u in export["users"]["data"] if u["ObjectIdentifier"] == f"{DOMAIN_SID_PREFIX}-2000")
    assert {"PrincipalSID": f"{DOMAIN_SID_PREFIX}-2001", "PrincipalType": "User",
            "RightName": "GenericAll", "IsInherited": False} in victim["Aces"]


def test_group_membership_resolves_to_the_members_sid_and_type():
    export = build_bloodhound_export(_graph(), DOMAIN)
    da = next(g for g in export["groups"]["data"] if g["ObjectIdentifier"] == f"{DOMAIN_SID_PREFIX}-512")
    assert da["Members"] == [{"ObjectIdentifier": f"{DOMAIN_SID_PREFIX}-2000", "ObjectType": "User"}]


def test_computer_name_prefers_dns_hostname_uppercased():
    export = build_bloodhound_export(_graph(), DOMAIN)
    dc = export["computers"]["data"][0]
    assert dc["Properties"]["name"] == "DC01.LAB.LOCAL"


def test_uncollected_sections_are_present_but_marked_not_collected():
    export = build_bloodhound_export(_graph(), DOMAIN)
    dc = export["computers"]["data"][0]
    assert dc["Sessions"]["Collected"] is False
    assert dc["LocalAdmins"]["Collected"] is False


def test_domain_sid_is_derived_from_a_collected_object_sid():
    export = build_bloodhound_export(_graph(), DOMAIN)
    assert export["domains"]["data"][0]["ObjectIdentifier"] == DOMAIN_SID_PREFIX


def _graph_with_builtin_administrators() -> GraphStore:
    g = GraphStore(":memory:")
    g.upsert_node(Node(
        id="CN=Administrators,CN=Builtin,DC=lab,DC=local", kind=NodeKind.GROUP, name="Administrators",
        properties={"objectSid": "S-1-5-32-544", "sAMAccountName": "Administrators"},
    ))
    g.upsert_node(Node(
        id="CN=DC01,DC=lab,DC=local", kind=NodeKind.COMPUTER, name="DC01",
        properties={"objectSid": f"{DOMAIN_SID_PREFIX}-3000", "sAMAccountName": "DC01$", "dNSHostName": "dc01.lab.local"},
    ))
    g.upsert_edge(Edge(source="CN=Administrators,CN=Builtin,DC=lab,DC=local", target="CN=DC01,DC=lab,DC=local", kind="AllExtendedRights"))
    return g


def test_builtin_group_objectidentifier_is_domain_prefixed():
    export = build_bloodhound_export(_graph_with_builtin_administrators(), DOMAIN)
    admins = next(g for g in export["groups"]["data"] if g["Properties"]["samaccountname"] == "Administrators")
    assert admins["ObjectIdentifier"] == "LAB.LOCAL-S-1-5-32-544"


def test_ace_referencing_a_builtin_group_uses_the_matching_prefixed_sid():
    export = build_bloodhound_export(_graph_with_builtin_administrators(), DOMAIN)
    dc = export["computers"]["data"][0]
    assert {"PrincipalSID": "LAB.LOCAL-S-1-5-32-544", "PrincipalType": "Group",
            "RightName": "AllExtendedRights", "IsInherited": False} in dc["Aces"]


def test_write_bloodhound_zip_produces_one_valid_json_file_per_type(tmp_path):
    export = build_bloodhound_export(_graph(), DOMAIN)
    out = tmp_path / "export.zip"
    write_bloodhound_zip(export, out)

    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
        assert names == {
            "users.json", "groups.json", "computers.json", "domains.json",
            "gpos.json", "ous.json", "containers.json",
        }
        for type_name in export:
            loaded = json.loads(zf.read(f"{type_name}.json"))
            assert loaded == export[type_name]
