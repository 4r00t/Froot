"""RpcClient — mocks impacket's dcerpc.v5 samr/lsad/lsat/srvs module-level
`hXxx` helpers (the same ones the real `rpcclient` tool calls) rather than
hitting a real DC, same approach as test_smb_client.py/test_ldap_client.py."""
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.rpc_client import RpcClient, RpcError


def _auth() -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x")


def _bound_client(dce=None) -> RpcClient:
    client = RpcClient("dc01.valhalla.local", _auth())
    client._smb_conn = MagicMock()
    for pipe_key in ("samr", "lsarpc", "srvsvc"):
        client._dces[pipe_key] = dce or MagicMock()
    return client


def _ustr(value: str):
    return {"Data": value}


def test_srvinfo_reads_server_info_102():
    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.srvs.hNetrServerGetInfo") as mock_fn:
        mock_fn.return_value = {
            "InfoStruct": {
                "ServerInfo102": {
                    "sv102_name": "DC01\x00",
                    "sv102_comment": "\x00",
                    "sv102_version_major": 10,
                    "sv102_version_minor": 0,
                    "sv102_platform_id": 500,
                }
            }
        }
        info = client.srvinfo()

    assert info == {"name": "DC01", "comment": "", "version": "10.0", "platform_id": 500}


def test_netshareenum_lists_shares():
    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.srvs.hNetrShareEnum") as mock_fn:
        mock_fn.return_value = {
            "InfoStruct": {
                "ShareInfo": {
                    "Level1": {
                        "Buffer": [
                            {"shi1_netname": "SYSVOL\x00", "shi1_remark": "\x00"},
                            {"shi1_netname": "NETLOGON\x00", "shi1_remark": "Logon\x00"},
                        ]
                    }
                }
            }
        }
        shares = client.netshareenum()

    assert [(s.name, s.remark) for s in shares] == [("SYSVOL", ""), ("NETLOGON", "Logon")]


def test_lsaquery_returns_domain_name_and_sid():
    client = _bound_client()
    sid = MagicMock()
    sid.formatCanonical.return_value = "S-1-5-21-111-222-333"
    with patch("froot.domains.ad.proto.rpc_client.lsad.hLsarOpenPolicy2") as mock_open, \
         patch("froot.domains.ad.proto.rpc_client.lsad.hLsarQueryInformationPolicy2") as mock_query:
        mock_open.return_value = {"PolicyHandle": MagicMock()}
        mock_query.return_value = {
            "PolicyInformation": {
                "PolicyPrimaryDomainInfo": {"Name": _ustr("VALHALLA"), "Sid": sid}
            }
        }
        info = client.lsaquery()

    assert info == {"domain": "VALHALLA", "sid": "S-1-5-21-111-222-333"}


def test_lookupnames_maps_each_name_to_a_full_sid():
    client = _bound_client()
    domain_sid = MagicMock()
    domain_sid.formatCanonical.return_value = "S-1-5-21-111-222-333"
    with patch("froot.domains.ad.proto.rpc_client.lsad.hLsarOpenPolicy2") as mock_open, \
         patch("froot.domains.ad.proto.rpc_client.lsat.hLsarLookupNames") as mock_lookup:
        mock_open.return_value = {"PolicyHandle": MagicMock()}
        mock_lookup.return_value = {
            "ReferencedDomains": {"Domains": [{"Sid": domain_sid}]},
            "TranslatedSids": {"Sids": [{"DomainIndex": 0, "RelativeId": 1104}]},
        }
        result = client.lookupnames(["athelstan"])

    assert result == {"athelstan": "S-1-5-21-111-222-333-1104"}


def test_enumdomusers_lists_rid_and_name():
    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.samr.hSamrConnect2") as mock_connect, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrLookupDomainInSamServer") as mock_lookup_domain, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrOpenDomain") as mock_open_domain, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrEnumerateUsersInDomain") as mock_enum:
        mock_connect.return_value = {"ServerHandle": MagicMock()}
        mock_lookup_domain.return_value = {"DomainId": MagicMock()}
        mock_open_domain.return_value = {"DomainHandle": MagicMock()}
        mock_enum.return_value = {
            "Buffer": {"Buffer": [{"RelativeId": 1104, "Name": _ustr("athelstan")}]}
        }
        users = client.enumdomusers()

    assert [(u.rid, u.name) for u in users] == [(1104, "athelstan")]


def test_queryuser_resolves_rid_then_queries_all_information():
    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.samr.hSamrConnect2") as mock_connect, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrLookupDomainInSamServer") as mock_lookup_domain, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrOpenDomain") as mock_open_domain, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrLookupNamesInDomain") as mock_lookup_names, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrOpenUser") as mock_open_user, \
         patch("froot.domains.ad.proto.rpc_client.samr.hSamrQueryInformationUser2") as mock_query:
        mock_connect.return_value = {"ServerHandle": MagicMock()}
        mock_lookup_domain.return_value = {"DomainId": MagicMock()}
        mock_open_domain.return_value = {"DomainHandle": MagicMock()}
        mock_lookup_names.return_value = {"RelativeIds": {"Element": [1104]}}
        mock_open_user.return_value = {"UserHandle": MagicMock()}
        mock_query.return_value = {
            "Buffer": {
                "All": {
                    "UserName": _ustr("athelstan"),
                    "FullName": _ustr("Athelstan the Monk"),
                    "AdminComment": _ustr(""),
                    "UserAccountControl": 512,
                    "BadPasswordCount": 0,
                    "LogonCount": 3,
                }
            }
        }
        user = client.queryuser("athelstan")

    assert user.rid == 1104
    assert user.username == "athelstan"
    assert user.full_name == "Athelstan the Monk"
    assert user.user_account_control == 512
    assert user.logon_count == 3


def test_operations_require_connect_first():
    client = RpcClient("dc01.valhalla.local", _auth())
    with pytest.raises(RpcError, match="not connected"):
        client.srvinfo()
