"""Kerberos AS-REQ/TGS-REQ primitives backing roasting.as-reproasting /
roasting.kerberoasting — mocks impacket's getKerberosTGT/getKerberosTGS and
pyasn1's decoder.decode (the same way test_rpc_client.py mocks dcerpc's
hXxx helpers) rather than crafting real DER-encoded Kerberos tickets."""
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.kerberos_client import (
    KerberosRoastError,
    asrep_roast_hash,
    kerberoast_hash,
)


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x", **kwargs)


class _Octets:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def asOctets(self) -> bytes:
        return self._data


def test_asrep_roast_hash_formats_rc4_hash():
    from impacket.krb5.kerberosv5 import KerberosError as _KE  # noqa: F401

    fake_as_rep = {"enc-part": {"etype": 23, "cipher": _Octets(b"\x11" * 16 + b"\x22" * 8)}}
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt, \
         patch("froot.domains.ad.proto.kerberos_client.decoder.decode") as mock_decode:
        mock_tgt.return_value = (b"raw-as-rep-bytes", None, MagicMock(), None)
        mock_decode.return_value = (fake_as_rep, b"")

        result = asrep_roast_hash("dc01.valhalla.local", _auth(), "athelstan")

    mock_tgt.assert_called_once()
    _, kwargs = mock_tgt.call_args
    assert kwargs["kerberoast_no_preauth"] is True
    assert result == (
        "$krb5asrep$23$athelstan@VALHALLA.LOCAL:"
        f"{('11' * 16)}${'22' * 8}"
    )


def test_asrep_roast_hash_formats_aes256_hash():
    fake_as_rep = {"enc-part": {"etype": 18, "cipher": _Octets(b"\xaa" * 20 + b"\xbb" * 12)}}
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt, \
         patch("froot.domains.ad.proto.kerberos_client.decoder.decode") as mock_decode:
        mock_tgt.return_value = (b"raw", None, MagicMock(), None)
        mock_decode.return_value = (fake_as_rep, b"")

        result = asrep_roast_hash("dc01.valhalla.local", _auth(), "athelstan")

    assert result == f"$krb5asrep$18$athelstan$VALHALLA.LOCAL${'bb' * 12}${'aa' * 20}"


def test_asrep_roast_hash_wraps_kerberos_error():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError()
        with pytest.raises(KerberosRoastError, match="athelstan"):
            asrep_roast_hash("dc01.valhalla.local", _auth(), "athelstan")


def test_kerberoast_hash_uses_down_level_logon_name_and_formats_rc4():
    fake_tgs = {
        "ticket": {
            "realm": "VALHALLA.LOCAL",
            "enc-part": {"etype": 23, "cipher": _Octets(b"\x33" * 16 + b"\x44" * 8)},
        }
    }
    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_operator_tgt, \
         patch("froot.domains.ad.proto.kerberos_client.getKerberosTGS") as mock_tgs, \
         patch("froot.domains.ad.proto.kerberos_client.decoder.decode") as mock_decode:
        mock_operator_tgt.return_value = (b"tgt", "cipher", "key", "session-key")
        mock_tgs.return_value = (b"tgs", "cipher", "old-key", "key")
        mock_decode.return_value = (fake_tgs, b"")

        result = kerberoast_hash("dc01.valhalla.local", _auth(), "svc_sql", "MSSQLSvc/dc01.valhalla.local:1433")

    principal_name = mock_tgs.call_args[0][0]
    assert principal_name.components == ["VALHALLA.LOCAL\\svc_sql"]
    assert result == (
        f"$krb5tgs$23$*svc_sql$VALHALLA.LOCAL$MSSQLSvc/dc01.valhalla.local~1433*$"
        f"{'33' * 16}${'44' * 8}"
    )


def test_kerberoast_hash_formats_aes128():
    fake_tgs = {
        "ticket": {
            "realm": "VALHALLA.LOCAL",
            "enc-part": {"etype": 17, "cipher": _Octets(b"\x55" * 20 + b"\x66" * 12)},
        }
    }
    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_operator_tgt, \
         patch("froot.domains.ad.proto.kerberos_client.getKerberosTGS") as mock_tgs, \
         patch("froot.domains.ad.proto.kerberos_client.decoder.decode") as mock_decode:
        mock_operator_tgt.return_value = (b"tgt", "cipher", "key", "session-key")
        mock_tgs.return_value = (b"tgs", "cipher", "old-key", "key")
        mock_decode.return_value = (fake_tgs, b"")

        result = kerberoast_hash("dc01.valhalla.local", _auth(), "svc_sql", "MSSQLSvc/dc01:1433")

    assert result == f"$krb5tgs$17$svc_sql$VALHALLA.LOCAL$*MSSQLSvc/dc01~1433*${'66' * 12}${'55' * 20}"


def test_kerberoast_hash_wraps_tgt_failure():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client._operator_tgt") as mock_operator_tgt:
        mock_operator_tgt.side_effect = KerberosError()
        with pytest.raises(KerberosRoastError, match="TGT"):
            kerberoast_hash("dc01.valhalla.local", _auth(), "svc_sql", "MSSQLSvc/dc01:1433")


def test_operator_tgt_tries_rc4_hash_first_then_falls_back_to_password():
    from froot.domains.ad.proto.kerberos_client import _operator_tgt

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = [Exception("etype not supported"), ("tgt", "cipher", "key", "session-key")]

        result = _operator_tgt("dc01.valhalla.local", _auth())

    assert result == ("tgt", "cipher", "key", "session-key")
    assert mock_tgt.call_count == 2
    first_call_kwargs = mock_tgt.call_args_list[0]
    second_call_args = mock_tgt.call_args_list[1][0]
    assert second_call_args[1] == "x"  # falls back to the real password


def test_operator_tgt_uses_pass_the_hash_directly_when_nt_hash_given():
    from froot.domains.ad.proto.kerberos_client import _operator_tgt

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = ("tgt", "cipher", "key", "session-key")
        _operator_tgt("dc01.valhalla.local", _auth(nt_hash="aad3b435b51404eeaad3b435b51404ee:ffeeddccbbaa99887766554433221100"))

    mock_tgt.assert_called_once()
    assert mock_tgt.call_count == 1
