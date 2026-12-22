"""kerberos_client.get_tgt()/save_ccache() (mocking getKerberosTGT/CCache
the same way test_kerberos_client.py mocks getKerberosTGT) and
kerberos.get-tgt (mocking get_tgt/save_ccache, same approach as
test_password_spray.py)."""
from unittest.mock import MagicMock, patch

import pytest

from froot.core.module import ModuleContext
from froot.domains.ad.modules.kerberos.get_tgt import GetTgtModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.kerberos_client import KerberosRoastError, get_tgt, save_ccache


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="ragnar", domain="valhalla.local", password="hunter2", **kwargs)


def test_get_tgt_uses_password_when_no_hash_or_aes_key():
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = (b"ticket-bytes", "cipher", "old-key", "session-key")
        ticket, old_key = get_tgt("dc01", _auth())

    assert ticket == b"ticket-bytes"
    assert old_key == "old-key"
    args, kwargs = mock_tgt.call_args
    assert args[1] == "hunter2"  # password
    assert args[3] == b"" and args[4] == b""  # lmhash/nthash empty
    assert kwargs["serverName"] is None


def test_get_tgt_prefers_aes_key_over_password():
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = (b"t", "c", "old-key", "s")
        get_tgt("dc01", _auth(aes_key="deadbeef" * 8))

    args, kwargs = mock_tgt.call_args
    assert args[1] == ""  # no password used
    assert args[5] == "deadbeef" * 8


def test_get_tgt_prefers_hash_over_password_when_no_aes_key():
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = (b"t", "c", "old-key", "s")
        get_tgt("dc01", _auth(nt_hash="aad3b435b51404eeaad3b435b51404ee:ffffffffffffffffffffffffffffffff"))

    args, kwargs = mock_tgt.call_args
    assert args[1] == ""
    assert args[4] == bytes.fromhex("ffffffffffffffffffffffffffffffff")


def test_get_tgt_passes_service_through_for_a_service_ticket():
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = (b"t", "c", "old-key", "s")
        get_tgt("dc01", _auth(), service="cifs/dc01.valhalla.local")

    _, kwargs = mock_tgt.call_args
    assert kwargs["serverName"] == "cifs/dc01.valhalla.local"


def test_get_tgt_wraps_kerberos_errors():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=24)
        with pytest.raises(KerberosRoastError):
            get_tgt("dc01", _auth())


def test_save_ccache_writes_file(tmp_path):
    out = tmp_path / "ragnar.ccache"
    with patch("froot.domains.ad.proto.kerberos_client.CCache") as mock_cls:
        instance = mock_cls.return_value
        save_ccache(b"ticket", "old-key", str(out))

    instance.fromTGT.assert_called_once_with(b"ticket", "old-key", "old-key")
    instance.saveFile.assert_called_once_with(str(out))


def _ctx(**params) -> ModuleContext:
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_get_tgt_module_saves_tgt_and_reports_path():
    ctx = _ctx(service=None, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_tgt.get_tgt") as mock_get, \
         patch("froot.domains.ad.modules.kerberos.get_tgt.save_ccache") as mock_save:
        mock_get.return_value = (b"ticket", "old-key")

        result = GetTgtModule().run(ctx)

    mock_get.assert_called_once_with("dc01.valhalla.local", ctx.auth, service=None)
    mock_save.assert_called_once_with(b"ticket", "old-key", "ragnar.ccache")
    assert "ragnar.ccache" in result.findings[0].summary
    assert "TGT" in result.findings[0].summary


def test_get_tgt_module_requests_service_ticket_with_service_option():
    ctx = _ctx(service="cifs/dc01.valhalla.local", out="custom.ccache")
    with patch("froot.domains.ad.modules.kerberos.get_tgt.get_tgt") as mock_get, \
         patch("froot.domains.ad.modules.kerberos.get_tgt.save_ccache") as mock_save:
        mock_get.return_value = (b"ticket", "old-key")

        result = GetTgtModule().run(ctx)

    mock_get.assert_called_once_with("dc01.valhalla.local", ctx.auth, service="cifs/dc01.valhalla.local")
    mock_save.assert_called_once_with(b"ticket", "old-key", "custom.ccache")
    assert "Service Ticket" in result.findings[0].summary


def test_get_tgt_module_reports_failure_without_raising():
    ctx = _ctx(service=None, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_tgt.get_tgt") as mock_get:
        mock_get.side_effect = KerberosRoastError("preauth required")

        result = GetTgtModule().run(ctx)

    assert "get-tgt failed" in result.findings[0].summary


def test_get_tgt_module_dry_run_does_not_call_get_tgt():
    ctx = _ctx(service=None, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_tgt.get_tgt") as mock_get:
        result = GetTgtModule().dry_run(ctx)

    mock_get.assert_not_called()
    assert "would request a TGT" in result.findings[0].summary
