"""RpcClient.account_domain_sid()/lookup_sids() (mocking impacket's lsad/
lsat hXxx helpers, same approach as test_rpc_client.py) and
enum.lookup-sid (mocking RpcClient, same approach as test_rpc_modules.py)."""
from unittest.mock import MagicMock, patch

import pytest

from froot.core.module import ModuleContext
from froot.domains.ad.modules.enum.lookup_sid import LookupSidModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.rpc_client import RpcClient


def _auth() -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x")


def _bound_client() -> RpcClient:
    client = RpcClient("dc01.valhalla.local", _auth())
    client._smb_conn = MagicMock()
    client._dces["lsarpc"] = MagicMock()
    return client


def test_account_domain_sid_reads_policy_account_domain_info():
    client = _bound_client()
    sid = MagicMock()
    sid.formatCanonical.return_value = "S-1-5-21-111-222-333"
    with patch("froot.domains.ad.proto.rpc_client.lsad.hLsarOpenPolicy2") as mock_open, \
         patch("froot.domains.ad.proto.rpc_client.lsad.hLsarQueryInformationPolicy2") as mock_query:
        mock_open.return_value = {"PolicyHandle": MagicMock()}
        mock_query.return_value = {"PolicyInformation": {"PolicyAccountDomainInfo": {"DomainSid": sid}}}

        result = client.account_domain_sid()

    assert result == "S-1-5-21-111-222-333"


def test_lookup_sids_skips_unknown_and_resolves_mapped():
    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.lsad.hLsarOpenPolicy2") as mock_open, \
         patch("froot.domains.ad.proto.rpc_client.lsat.hLsarLookupSids") as mock_lookup:
        mock_open.return_value = {"PolicyHandle": MagicMock()}
        mock_lookup.return_value = {
            "ReferencedDomains": {"Domains": [{"Name": {"Data": "VALHALLA"}}]},
            "TranslatedNames": {
                "Names": [
                    {"Use": 1, "Name": {"Data": "Administrator"}, "DomainIndex": 0},  # SidTypeUser
                    {"Use": 8, "Name": {"Data": ""}, "DomainIndex": -1},  # SidTypeUnknown
                ]
            },
        }

        results = client.lookup_sids(["S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-501"])

    assert results == [("S-1-5-21-1-2-3-500", "VALHALLA", "Administrator", "SidTypeUser")]


def test_lookup_sids_returns_empty_on_status_none_mapped():
    from impacket.dcerpc.v5.rpcrt import DCERPCException

    client = _bound_client()
    with patch("froot.domains.ad.proto.rpc_client.lsad.hLsarOpenPolicy2") as mock_open, \
         patch("froot.domains.ad.proto.rpc_client.lsat.hLsarLookupSids") as mock_lookup:
        mock_open.return_value = {"PolicyHandle": MagicMock()}
        mock_lookup.side_effect = DCERPCException("STATUS_NONE_MAPPED")

        assert client.lookup_sids(["S-1-5-21-1-2-3-999"]) == []


def _ctx(**params) -> ModuleContext:
    auth = _auth()
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=auth, store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_lookup_sid_module_brute_forces_in_batches_and_reports_resolved_names():
    ctx = _ctx(max_rid=1500, domain_sid=False)
    with patch("froot.domains.ad.modules.enum.lookup_sid.RpcClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.account_domain_sid.return_value = "S-1-5-21-1-2-3"
        instance.lookup_sids.side_effect = [
            [("S-1-5-21-1-2-3-500", "VALHALLA", "Administrator", "SidTypeUser")],
            [],
        ]

        result = LookupSidModule().run(ctx)

    assert instance.lookup_sids.call_count == 2
    first_batch = instance.lookup_sids.call_args_list[0][0][0]
    assert len(first_batch) == 1000
    assert len(result.findings) == 1
    assert "Administrator" in result.findings[0].summary


def test_lookup_sid_module_uses_ad_domain_sid_when_requested():
    ctx = _ctx(max_rid=10, domain_sid=True)
    with patch("froot.domains.ad.modules.enum.lookup_sid.RpcClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.lsaquery.return_value = {"domain": "VALHALLA", "sid": "S-1-5-21-9-9-9"}
        instance.lookup_sids.return_value = []

        LookupSidModule().run(ctx)

    instance.account_domain_sid.assert_not_called()
    instance.lsaquery.assert_called_once()


def test_lookup_sid_module_reports_when_nothing_resolves():
    ctx = _ctx(max_rid=5, domain_sid=False)
    with patch("froot.domains.ad.modules.enum.lookup_sid.RpcClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.account_domain_sid.return_value = "S-1-5-21-1-2-3"
        instance.lookup_sids.return_value = []

        result = LookupSidModule().run(ctx)

    assert len(result.findings) == 1
    assert "no SIDs resolved" in result.findings[0].summary
