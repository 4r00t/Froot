"""Regression test for a bug found testing against a live GOAD lab: ldap3's
entry_attributes_as_dict always wraps every value in a list, even
single-valued attributes, so sAMAccountName came back as ['helga'] instead of
'helga'. str(['helga']) is "['helga']", which became the literal node name in
the graph, so `acl from helga` could never find the node. member/memberOf/
servicePrincipalName are genuinely multi-valued and must stay lists — unwrapping
a group with exactly one member would otherwise turn its DN string into
something iterated character-by-character in ldap_groups.py.
"""
from froot.domains.ad.proto.ldap_client import _normalize_attrs


def test_single_valued_attribute_is_unwrapped_from_its_list():
    attrs = _normalize_attrs({"sAMAccountName": ["helga"], "distinguishedName": ["CN=helga,DC=lab"]})
    assert attrs["sAMAccountName"] == "helga"
    assert attrs["distinguishedName"] == "CN=helga,DC=lab"


def test_member_stays_a_list_even_with_a_single_entry():
    attrs = _normalize_attrs({"member": ["CN=helga,DC=lab"]})
    assert attrs["member"] == ["CN=helga,DC=lab"]


def test_memberof_and_serviceprincipalname_stay_lists_with_one_entry():
    attrs = _normalize_attrs({"memberOf": ["CN=Domain Admins,DC=lab"], "servicePrincipalName": ["HTTP/x"]})
    assert attrs["memberOf"] == ["CN=Domain Admins,DC=lab"]
    assert attrs["servicePrincipalName"] == ["HTTP/x"]


def test_genuinely_multi_valued_attribute_is_left_as_a_list():
    attrs = _normalize_attrs({"member": ["CN=a,DC=lab", "CN=b,DC=lab"]})
    assert attrs["member"] == ["CN=a,DC=lab", "CN=b,DC=lab"]


def test_empty_list_is_left_alone():
    attrs = _normalize_attrs({"description": []})
    assert attrs["description"] == []
