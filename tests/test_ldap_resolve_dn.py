"""LdapClient.resolve_dn — live sAMAccountName -> DN lookup used by
rpc.set-password / rpc.add-member instead of the local graph db
(found not-handy to require a prior `enum` run just to populate it)."""
from unittest.mock import MagicMock

import pytest

from froot.domains.ad.proto.ldap_client import LdapClient, LdapError
from froot.domains.ad.proto.auth import AuthContext


def _client_with_entries(entries) -> LdapClient:
    client = LdapClient("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))
    mock_conn = MagicMock()
    mock_conn.entries = entries
    client._conn = mock_conn
    return client


def _entry(dn: str):
    e = MagicMock()
    e.entry_dn = dn
    e.entry_attributes_as_dict = {"distinguishedName": [dn]}
    return e


def test_resolve_dn_returns_the_single_match():
    client = _client_with_entries([_entry("CN=athelstan,OU=Vikings,DC=valhalla,DC=local")])
    assert client.resolve_dn("athelstan") == "CN=athelstan,OU=Vikings,DC=valhalla,DC=local"


def test_resolve_dn_raises_when_nothing_matches():
    client = _client_with_entries([])
    with pytest.raises(LdapError, match="no object found"):
        client.resolve_dn("nobody")


def test_resolve_dn_raises_on_ambiguous_match():
    client = _client_with_entries([_entry("CN=a,DC=x"), _entry("CN=b,DC=x")])
    with pytest.raises(LdapError, match="ambiguous"):
        client.resolve_dn("dup")


def test_resolve_dn_requires_connect_first():
    client = LdapClient("dc01.lab.local", AuthContext(username="op", domain="lab.local", password="x"))
    with pytest.raises(LdapError, match="not connected"):
        client.resolve_dn("athelstan")
