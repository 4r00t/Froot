"""kerberos_client.get_st()/save_ccache_tgs() (mocking getKerberosTGT/
getKerberosTGS/sendReceive the same way test_kerberos_client.py mocks
these primitives — crafting just enough fake ASN.1 to decode, not real
DER-encoded tickets) and kerberos.get-st (mocking get_st/save_ccache_tgs,
same approach as test_get_tgt.py)."""
from unittest.mock import MagicMock, patch

import pytest
from pyasn1.codec.der import encoder

from froot.core.module import ModuleContext
from froot.domains.ad.modules.kerberos.get_st import GetStModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.kerberos_client import KerberosRoastError, get_st, save_ccache_tgs


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="ragnar", domain="valhalla.local", password="hunter2", **kwargs)


def _fake_as_rep_bytes() -> bytes:
    from impacket.krb5.asn1 import AS_REP
    from pyasn1.codec.der import decoder as _decoder

    # A real AS-REP is what getKerberosTGT() would have returned — tests
    # mock that call, so this only needs to decode successfully as one.
    as_rep = AS_REP()
    as_rep["pvno"] = 5
    as_rep["msg-type"] = 11
    as_rep["crealm"] = "VALHALLA.LOCAL"
    as_rep["cname"]["name-type"] = 1
    as_rep["cname"]["name-string"][0] = "ragnar"
    as_rep["ticket"] = as_rep["ticket"].clone(tagSet=as_rep["ticket"].tagSet, cloneValueFlag=True)
    as_rep["ticket"]["tkt-vno"] = 5
    as_rep["ticket"]["realm"] = "VALHALLA.LOCAL"
    as_rep["ticket"]["sname"]["name-type"] = 2
    as_rep["ticket"]["sname"]["name-string"][0] = "krbtgt"
    as_rep["ticket"]["enc-part"]["etype"] = 18
    as_rep["ticket"]["enc-part"]["kvno"] = 2
    as_rep["ticket"]["enc-part"]["cipher"] = b"\x00" * 32
    as_rep["enc-part"]["etype"] = 18
    as_rep["enc-part"]["cipher"] = b"\x00" * 32
    return encoder.encode(as_rep)


def test_get_st_plain_requests_a_tgs_for_the_operators_own_tgt():
    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_tgt, \
         patch("froot.domains.ad.proto.kerberos_client.getKerberosTGS") as mock_tgs:
        mock_tgt.return_value = (b"tgt-bytes", MagicMock(), "old-tgt-key", "session-key")
        mock_tgs.return_value = (b"tgs-bytes", MagicMock(), "old-key-from-tgs", "new-key")

        ticket, old_key = get_st("dc01", _auth(), "cifs/dc01.valhalla.local")

    assert ticket == b"tgs-bytes"
    assert old_key == "old-key-from-tgs"
    args, _ = mock_tgs.call_args
    assert args[0].components == ["cifs", "dc01.valhalla.local"]


def test_get_st_impersonate_does_s4u2self_then_s4u2proxy():
    as_rep_bytes = _fake_as_rep_bytes()
    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_tgt, \
         patch("froot.domains.ad.proto.kerberos_client._s4u2self") as mock_self, \
         patch("froot.domains.ad.proto.kerberos_client._s4u2proxy") as mock_proxy:
        cipher = MagicMock()
        mock_tgt.return_value = (as_rep_bytes, cipher, "old-tgt-key", "session-key")
        mock_self.return_value = b"s4u2self-bytes"
        mock_proxy.return_value = b"final-bytes"

        ticket, old_key = get_st("dc01", _auth(), "cifs/dc01.valhalla.local", impersonate="administrator")

    mock_self.assert_called_once_with(_auth(), "VALHALLA.LOCAL", as_rep_bytes, cipher, "session-key", "administrator")
    mock_proxy.assert_called_once_with(
        _auth(), "VALHALLA.LOCAL", "dc01", as_rep_bytes, cipher, "session-key",
        b"s4u2self-bytes", "cifs/dc01.valhalla.local",
    )
    assert ticket == b"final-bytes"
    assert old_key == "session-key"  # the ORIGINAL TGT session key, not a new one from S4U


def test_get_st_self_only_stops_after_s4u2self():
    as_rep_bytes = _fake_as_rep_bytes()
    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_tgt, \
         patch("froot.domains.ad.proto.kerberos_client._s4u2self") as mock_self, \
         patch("froot.domains.ad.proto.kerberos_client._s4u2proxy") as mock_proxy:
        mock_tgt.return_value = (as_rep_bytes, MagicMock(), "old-tgt-key", "session-key")
        mock_self.return_value = b"s4u2self-bytes"

        ticket, old_key = get_st("dc01", _auth(), "cifs/dc01.valhalla.local", impersonate="administrator", self_only=True)

    mock_proxy.assert_not_called()
    assert ticket == b"s4u2self-bytes"
    assert old_key == "session-key"


def test_get_st_wraps_kerberos_errors():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=13)  # KDC_ERR_BADOPTION
        with pytest.raises(KerberosRoastError):
            get_st("dc01", _auth(), "cifs/dc01.valhalla.local", impersonate="administrator")


def test_save_ccache_tgs_writes_file():
    with patch("froot.domains.ad.proto.kerberos_client.CCache") as mock_cls:
        instance = mock_cls.return_value
        save_ccache_tgs(b"ticket", "old-key", "out.ccache")

    instance.fromTGS.assert_called_once_with(b"ticket", "old-key", "old-key")
    instance.saveFile.assert_called_once_with("out.ccache")


def _ctx(**params) -> ModuleContext:
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_get_st_module_plain_saves_and_reports_path():
    ctx = _ctx(spn="cifs/dc01.valhalla.local", impersonate=None, self=False, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_st.get_st") as mock_get, \
         patch("froot.domains.ad.modules.kerberos.get_st.save_ccache_tgs") as mock_save:
        mock_get.return_value = (b"ticket", "old-key")

        result = GetStModule().run(ctx)

    mock_get.assert_called_once_with("dc01.valhalla.local", ctx.auth, "cifs/dc01.valhalla.local",
                                      impersonate=None, self_only=False)
    mock_save.assert_called_once_with(b"ticket", "old-key", "ragnar.ccache")
    assert "ragnar.ccache" in result.findings[0].summary


def test_get_st_module_impersonate_saves_under_impersonated_name_by_default():
    ctx = _ctx(spn="cifs/dc01.valhalla.local", impersonate="administrator", self=False, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_st.get_st") as mock_get, \
         patch("froot.domains.ad.modules.kerberos.get_st.save_ccache_tgs") as mock_save:
        mock_get.return_value = (b"ticket", "old-key")

        result = GetStModule().run(ctx)

    mock_save.assert_called_once_with(b"ticket", "old-key", "administrator.ccache")
    assert "impersonating administrator" in result.findings[0].summary
    assert result.findings[0].severity == "high"


def test_get_st_module_rejects_self_without_impersonate():
    ctx = _ctx(spn="cifs/dc01.valhalla.local", impersonate=None, self=True, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_st.get_st") as mock_get:
        result = GetStModule().run(ctx)

    mock_get.assert_not_called()
    assert "--self only makes sense" in result.findings[0].summary


def test_get_st_module_reports_failure_without_raising():
    ctx = _ctx(spn="cifs/dc01.valhalla.local", impersonate=None, self=False, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_st.get_st") as mock_get:
        mock_get.side_effect = KerberosRoastError("KDC_ERR_BADOPTION")

        result = GetStModule().run(ctx)

    assert "get-st failed" in result.findings[0].summary


def test_get_st_module_dry_run_does_not_call_get_st():
    ctx = _ctx(spn="cifs/dc01.valhalla.local", impersonate="administrator", self=False, out=None)
    with patch("froot.domains.ad.modules.kerberos.get_st.get_st") as mock_get:
        result = GetStModule().dry_run(ctx)

    mock_get.assert_not_called()
    assert "S4U2Self+S4U2Proxy" in result.findings[0].summary
