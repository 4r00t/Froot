"""LdapClient.get_owner_sid/set_owner/resolve_sid (mocking search_security_descriptors
the same way test_ldap_resolve_dn.py mocks search(), plus real impacket
ldaptypes structures so the OwnerSid parse/rewrite is exercised for real)
and rpc.owner-edit (mocking LdapClient, same approach as the existing
rpc module tests)."""
from unittest.mock import MagicMock, patch

import pytest
from impacket.ldap import ldaptypes

from froot.core.module import ModuleContext
from froot.domains.ad.modules.rpc.owner_edit import OwnerEditModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ldap_client import LdapClient, LdapError


def _auth() -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x")


def _client() -> LdapClient:
    client = LdapClient("dc01.valhalla.local", _auth())
    client._conn = MagicMock()
    return client


def _sd_bytes(owner_sid: str) -> bytes:
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 0
    owner = ldaptypes.LDAP_SID()
    owner.fromCanonical(owner_sid)
    sd["OwnerSid"] = owner
    group = ldaptypes.LDAP_SID()
    group.fromCanonical("S-1-5-21-1-2-3-512")
    sd["GroupSid"] = group
    sd["Sacl"] = b""
    dacl = ldaptypes.ACL()
    dacl["AclRevision"] = 2
    dacl["Sbz1"] = 0
    dacl["Sbz2"] = 0
    dacl.aces = []
    sd["Dacl"] = dacl
    return sd.getData()


def test_get_owner_sid_parses_current_owner():
    client = _client()
    with patch.object(client, "search_security_descriptors") as mock_search:
        mock_search.return_value = [("CN=target,DC=valhalla,DC=local", {}, _sd_bytes("S-1-5-21-1-2-3-500"))]
        owner = client.get_owner_sid("CN=target,DC=valhalla,DC=local")

    assert owner == "S-1-5-21-1-2-3-500"
    mock_search.assert_called_once_with("(distinguishedName=CN=target,DC=valhalla,DC=local)")


def test_get_owner_sid_raises_when_object_not_found():
    client = _client()
    with patch.object(client, "search_security_descriptors", return_value=[]):
        with pytest.raises(LdapError, match="object not found"):
            client.get_owner_sid("CN=nobody,DC=valhalla,DC=local")


def test_set_owner_rewrites_ownersid_and_modifies():
    client = _client()
    client._conn.modify.return_value = True
    with patch.object(client, "search_security_descriptors") as mock_search:
        mock_search.return_value = [("CN=target,DC=valhalla,DC=local", {}, _sd_bytes("S-1-5-21-1-2-3-500"))]
        client.set_owner("CN=target,DC=valhalla,DC=local", "S-1-5-21-1-2-3-999")

    assert client._conn.modify.call_count == 1
    dn, changes = client._conn.modify.call_args[0]
    assert dn == "CN=target,DC=valhalla,DC=local"
    written_sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=changes["nTSecurityDescriptor"][0][1][0])
    assert written_sd["OwnerSid"].formatCanonical() == "S-1-5-21-1-2-3-999"


def test_set_owner_raises_on_modify_failure():
    client = _client()
    client._conn.modify.return_value = False
    client._conn.result = {"description": "insufficientAccessRights"}
    with patch.object(client, "search_security_descriptors") as mock_search:
        mock_search.return_value = [("CN=target,DC=valhalla,DC=local", {}, _sd_bytes("S-1-5-21-1-2-3-500"))]
        with pytest.raises(LdapError, match="owner modify"):
            client.set_owner("CN=target,DC=valhalla,DC=local", "S-1-5-21-1-2-3-999")


def test_resolve_sid_passes_through_an_already_canonical_sid():
    client = _client()
    assert client.resolve_sid("S-1-5-21-1-2-3-500") == "S-1-5-21-1-2-3-500"
    client._conn.search.assert_not_called()


def test_resolve_sid_looks_up_sam_account_name():
    client = _client()
    entry = MagicMock()
    entry.entry_dn = "CN=attacker,DC=valhalla,DC=local"
    entry.entry_attributes_as_dict = {"objectSid": ["S-1-5-21-1-2-3-1337"]}
    client._conn.entries = [entry]

    assert client.resolve_sid("attacker") == "S-1-5-21-1-2-3-1337"


def test_resolve_sid_raises_when_nothing_matches():
    client = _client()
    client._conn.entries = []
    with pytest.raises(LdapError, match="no object found"):
        client.resolve_sid("nobody")


def _ctx(**params) -> ModuleContext:
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_owner_edit_module_read_reports_current_owner_only():
    ctx = _ctx(target="victim", new_owner=None, action="read")
    with patch("froot.domains.ad.modules.rpc.owner_edit.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.return_value = "CN=victim,DC=valhalla,DC=local"
        instance.get_owner_sid.return_value = "S-1-5-21-1-2-3-500"

        result = OwnerEditModule().run(ctx)

    instance.set_owner.assert_not_called()
    mock_cls.return_value.connect.assert_called_once_with(use_ssl=False)
    assert len(result.findings) == 1
    assert "S-1-5-21-1-2-3-500" in result.findings[0].summary


def test_owner_edit_module_write_resolves_and_sets_new_owner():
    ctx = _ctx(target="victim", new_owner="attacker", action="write")
    with patch("froot.domains.ad.modules.rpc.owner_edit.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.return_value = "CN=victim,DC=valhalla,DC=local"
        instance.get_owner_sid.return_value = "S-1-5-21-1-2-3-500"
        instance.resolve_sid.return_value = "S-1-5-21-1-2-3-1337"

        result = OwnerEditModule().run(ctx)

    instance.resolve_sid.assert_called_once_with("attacker")
    instance.set_owner.assert_called_once_with("CN=victim,DC=valhalla,DC=local", "S-1-5-21-1-2-3-1337")
    mock_cls.return_value.connect.assert_called_once_with(use_ssl=True)
    assert any("set owner" in f.summary for f in result.findings)


def test_owner_edit_module_write_requires_new_owner():
    ctx = _ctx(target="victim", new_owner=None, action="write")
    with patch("froot.domains.ad.modules.rpc.owner_edit.LdapClient") as mock_cls:
        result = OwnerEditModule().run(ctx)

    mock_cls.assert_not_called()
    assert "--new-owner is required" in result.findings[0].summary


def test_owner_edit_module_dry_run_does_not_write():
    ctx = _ctx(target="victim", new_owner="attacker", action="write")
    with patch("froot.domains.ad.modules.rpc.owner_edit.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.return_value = "CN=victim,DC=valhalla,DC=local"
        instance.get_owner_sid.return_value = "S-1-5-21-1-2-3-500"

        result = OwnerEditModule().dry_run(ctx)

    instance.set_owner.assert_not_called()
    instance.resolve_sid.assert_not_called()
    assert "would overwrite the owner" in result.findings[0].summary
