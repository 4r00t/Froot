"""New `froot smb` shell operations on SmbClient — mocks impacket's
SMBConnection the same way test_ldap_client.py-adjacent tests mock ldap3,
rather than hitting a real SMB host."""
from unittest.mock import MagicMock, mock_open, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.smb_client import SmbClient, SmbError


def _auth() -> AuthContext:
    return AuthContext(username="operator", domain="lab.local", password="x")


def _connected_client(mock_conn) -> SmbClient:
    client = SmbClient("dc01.lab.local", _auth())
    client._conn = mock_conn
    return client


def test_get_file_writes_local_file_via_impacket_callback():
    mock_conn = MagicMock()
    client = _connected_client(mock_conn)

    with patch("builtins.open", mock_open()) as mocked_open:
        client.get_file("C$", "\\temp\\loot.txt", "loot.txt")

    mocked_open.assert_called_once_with("loot.txt", "wb")
    share, path, callback = mock_conn.getFile.call_args[0]
    assert (share, path) == ("C$", "\\temp\\loot.txt")
    assert callback == mocked_open().write


def test_put_file_reads_local_file_via_impacket_callback():
    mock_conn = MagicMock()
    client = _connected_client(mock_conn)

    with patch("builtins.open", mock_open(read_data=b"payload")) as mocked_open:
        client.put_file("C$", "payload.exe", "\\temp\\payload.exe")

    mocked_open.assert_called_once_with("payload.exe", "rb")
    share, path, callback = mock_conn.putFile.call_args[0]
    assert (share, path) == ("C$", "\\temp\\payload.exe")
    assert callback == mocked_open().read


def test_mkdir_rmdir_delete_rename_delegate_to_impacket():
    mock_conn = MagicMock()
    client = _connected_client(mock_conn)

    client.mkdir("C$", "\\temp\\new")
    mock_conn.createDirectory.assert_called_once_with("C$", "\\temp\\new")

    client.rmdir("C$", "\\temp\\new")
    mock_conn.deleteDirectory.assert_called_once_with("C$", "\\temp\\new")

    client.delete("C$", "\\temp\\file.txt")
    mock_conn.deleteFile.assert_called_once_with("C$", "\\temp\\file.txt")

    client.rename("C$", "\\temp\\a.txt", "\\temp\\b.txt")
    mock_conn.rename.assert_called_once_with("C$", "\\temp\\a.txt", "\\temp\\b.txt")


def test_shell_operations_require_connect_first():
    client = SmbClient("dc01.lab.local", _auth())
    with pytest.raises(SmbError, match="not connected"):
        client.mkdir("C$", "\\temp\\new")
    with pytest.raises(SmbError, match="not connected"):
        client.delete("C$", "\\temp\\file.txt")
