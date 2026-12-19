"""WinrmClient wraps pywinrm's Session the way smb_client.py wraps
impacket's SMBConnection — these mock `winrm.Session` directly rather than
hitting a real WinRM host."""
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.winrm_client import WinrmClient, WinrmError


def _auth(**overrides) -> AuthContext:
    base = dict(username="operator", domain="lab.local", password="x")
    base.update(overrides)
    return AuthContext(**base)


def _fake_result(status_code=0, out=b"ok", err=b""):
    r = MagicMock()
    r.status_code = status_code
    r.std_out = out
    r.std_err = err
    return r


def test_connect_builds_an_ntlm_session_and_probes_it():
    with patch("froot.domains.ad.proto.winrm_client.winrm") as mock_winrm:
        mock_session = MagicMock()
        mock_session.run_ps.return_value = _fake_result(out=b"5")
        mock_winrm.Session.return_value = mock_session

        client = WinrmClient("10.0.0.5", _auth()).connect()

        endpoint, kwargs = mock_winrm.Session.call_args
        assert endpoint[0] == "http://10.0.0.5:5985/wsman"
        assert kwargs["transport"] == "ntlm"
        assert kwargs["auth"] == ("lab.local\\operator", "x")
        mock_session.run_ps.assert_called_once()
        client.close()


def test_connect_uses_kerberos_transport_and_bare_principal():
    with patch("froot.domains.ad.proto.winrm_client.winrm") as mock_winrm:
        mock_session = MagicMock()
        mock_session.run_ps.return_value = _fake_result()
        mock_winrm.Session.return_value = mock_session

        WinrmClient("10.0.0.5", _auth(use_kerberos=True)).connect()

        _, kwargs = mock_winrm.Session.call_args
        assert kwargs["transport"] == "kerberos"
        assert kwargs["auth"] == ("lab.local\\operator", "x")


def test_connect_with_ssl_uses_https_and_port_5986():
    with patch("froot.domains.ad.proto.winrm_client.winrm") as mock_winrm:
        mock_session = MagicMock()
        mock_session.run_ps.return_value = _fake_result()
        mock_winrm.Session.return_value = mock_session

        WinrmClient("10.0.0.5", _auth(), use_ssl=True).connect()

        endpoint, kwargs = mock_winrm.Session.call_args
        assert endpoint[0] == "https://10.0.0.5:5986/wsman"
        assert kwargs["server_cert_validation"] == "ignore"


def test_pass_the_hash_is_refused_rather_than_silently_broken():
    """See winrm_client.py's module docstring — pywinrm's NTLM transport has
    no verified hash-injection hook and there's no live WinRM host to test
    one against, so -H must fail loudly, not silently authenticate wrong."""
    with pytest.raises(WinrmError, match="pass-the-hash"):
        WinrmClient("10.0.0.5", _auth(password=None, nt_hash="aad3b435b51404eeaad3b435b51404ee:deadbeef"))


def test_run_ps_decodes_output_and_wraps_transport_errors():
    with patch("froot.domains.ad.proto.winrm_client.winrm") as mock_winrm:
        mock_session = MagicMock()
        mock_session.run_ps.side_effect = [_fake_result(out=b"probe"), _fake_result(out=b"hello"), RuntimeError("boom")]
        mock_winrm.Session.return_value = mock_session

        client = WinrmClient("10.0.0.5", _auth()).connect()
        result = client.run_ps("Write-Output hello")
        assert result.std_out == "hello"

        with pytest.raises(WinrmError, match="boom"):
            client.run_ps("whatever")


def test_run_cmd_and_run_ps_require_connect_first():
    client = WinrmClient("10.0.0.5", _auth())
    with pytest.raises(WinrmError, match="not connected"):
        client.run_cmd("whoami")
    with pytest.raises(WinrmError, match="not connected"):
        client.run_ps("whoami")
