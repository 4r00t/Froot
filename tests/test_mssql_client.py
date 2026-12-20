"""MssqlClient — mocks impacket's tds.MSSQL class (the same way
test_smb_client.py mocks SMBConnection and test_rpc_client.py mocks the
dcerpc hXxx helpers) rather than hitting a real SQL Server."""
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.mssql_client import MssqlClient, MssqlError


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="sa", domain="valhalla.local", password="x", **kwargs)


def test_connect_uses_sql_server_auth_by_default():
    with patch("froot.domains.ad.proto.mssql_client.MSSQL") as mock_cls:
        instance = mock_cls.return_value
        instance.login.return_value = True

        client = MssqlClient("dc01.valhalla.local", _auth(), port=1433, database="master").connect()

    mock_cls.assert_called_once_with("dc01.valhalla.local", port=1433, remoteName="dc01.valhalla.local")
    instance.connect.assert_called_once()
    instance.login.assert_called_once_with(
        "master", "sa", "x", "valhalla.local", hashes=None, useWindowsAuth=False,
    )
    assert client.conn is instance


def test_connect_passes_windows_auth_flag_through():
    with patch("froot.domains.ad.proto.mssql_client.MSSQL") as mock_cls:
        instance = mock_cls.return_value
        instance.login.return_value = True

        MssqlClient("dc01.valhalla.local", _auth()).connect(windows_auth=True)

    instance.login.assert_called_once()
    assert instance.login.call_args.kwargs["useWindowsAuth"] is True


def test_connect_builds_lmhash_nthash_pair_from_nt_hash():
    auth = _auth(nt_hash="aad3b435b51404eeaad3b435b51404ee:ffeeddccbbaa99887766554433221100")
    with patch("froot.domains.ad.proto.mssql_client.MSSQL") as mock_cls:
        instance = mock_cls.return_value
        instance.login.return_value = True

        MssqlClient("dc01.valhalla.local", auth).connect()

    assert instance.login.call_args.kwargs["hashes"] == (
        "aad3b435b51404eeaad3b435b51404ee:ffeeddccbbaa99887766554433221100"
    )


def test_connect_uses_kerberos_login_when_requested():
    auth = _auth(use_kerberos=True, aes_key="deadbeef", dc_ip="10.0.0.1")
    with patch("froot.domains.ad.proto.mssql_client.MSSQL") as mock_cls:
        instance = mock_cls.return_value
        instance.kerberosLogin.return_value = True

        MssqlClient("dc01.valhalla.local", auth).connect()

    instance.kerberosLogin.assert_called_once_with(
        None, "sa", "x", "valhalla.local", hashes=None, aesKey="deadbeef", kdcHost="10.0.0.1",
    )
    instance.login.assert_not_called()


def test_connect_raises_mssql_error_on_failed_login():
    with patch("froot.domains.ad.proto.mssql_client.MSSQL") as mock_cls:
        instance = mock_cls.return_value
        instance.login.return_value = False

        with pytest.raises(MssqlError, match="login failed"):
            MssqlClient("dc01.valhalla.local", _auth()).connect()


def test_close_disconnects_the_underlying_connection():
    client = MssqlClient("dc01.valhalla.local", _auth())
    client.conn = MagicMock()
    client.close()
    client.conn.disconnect.assert_called_once()
