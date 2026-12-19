"""FtpClient wraps stdlib ftplib.FTP the way smb_client.py wraps impacket's
SMBConnection — mocks ftplib.FTP directly rather than hitting a real FTP
server."""
from ftplib import error_perm
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ftp_client import FtpClient, FtpError


def _auth(**overrides) -> AuthContext:
    base = dict(username="operator", domain="lab.local", password="x")
    base.update(overrides)
    return AuthContext(**base)


def test_connect_logs_in_with_username_and_password():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        FtpClient("10.0.0.5", _auth()).connect()
        mock_ftp.connect.assert_called_once_with("10.0.0.5", 21, timeout=10.0)
        mock_ftp.login.assert_called_once_with("operator", "x")


def test_anonymous_auth_logs_in_with_no_arguments():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        FtpClient("10.0.0.5", _auth(username="", password=None, anonymous=True)).connect()
        mock_ftp.login.assert_called_once_with()


def test_connect_failure_raises_ftp_error_not_the_raw_exception():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp_cls.return_value.login.side_effect = error_perm("530 Login incorrect")
        with pytest.raises(FtpError, match="530"):
            FtpClient("10.0.0.5", _auth()).connect()


def test_list_dir_uses_mlsd_and_skips_dot_entries():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        mock_ftp.mlsd.return_value = [
            (".", {"type": "dir"}), ("..", {"type": "dir"}),
            ("pub", {"type": "dir"}), ("readme.txt", {"type": "file"}),
        ]
        client = FtpClient("10.0.0.5", _auth()).connect()
        entries = client.list_dir("/")

    names = {(e.name, e.is_dir) for e in entries}
    assert names == {("pub", True), ("readme.txt", False)}


def test_list_dir_falls_back_to_nlst_when_mlsd_unsupported():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        mock_ftp.mlsd.side_effect = error_perm("500 MLSD not understood")
        mock_ftp.nlst.return_value = ["/pub/readme.txt"]
        client = FtpClient("10.0.0.5", _auth()).connect()
        entries = client.list_dir("/pub")

    assert [e.name for e in entries] == ["readme.txt"]
    assert entries[0].is_dir is False


def test_welcome_and_list_dir_require_connect_first():
    client = FtpClient("10.0.0.5", _auth())
    with pytest.raises(FtpError, match="not connected"):
        client.welcome()
    with pytest.raises(FtpError, match="not connected"):
        client.list_dir()


def test_get_file_writes_local_file_via_retrbinary():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls, patch("builtins.open", MagicMock()) as mocked_open:
        mock_ftp = mock_ftp_cls.return_value
        client = FtpClient("10.0.0.5", _auth()).connect()
        client.get_file("/pub/loot.txt", "loot.txt")

    mocked_open.assert_called_once_with("loot.txt", "wb")
    cmd, callback = mock_ftp.retrbinary.call_args[0]
    assert cmd == "RETR /pub/loot.txt"
    assert callback == mocked_open().__enter__().write


def test_put_file_reads_local_file_via_storbinary():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls, patch("builtins.open", MagicMock()) as mocked_open:
        mock_ftp = mock_ftp_cls.return_value
        client = FtpClient("10.0.0.5", _auth()).connect()
        client.put_file("payload.exe", "/pub/payload.exe")

    mocked_open.assert_called_once_with("payload.exe", "rb")
    cmd, fh = mock_ftp.storbinary.call_args[0]
    assert cmd == "STOR /pub/payload.exe"
    assert fh == mocked_open().__enter__()


def test_pwd_cwd_mkdir_rmdir_delete_rename_delegate_to_ftplib():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        mock_ftp.pwd.return_value = "/pub"
        client = FtpClient("10.0.0.5", _auth()).connect()

        assert client.pwd() == "/pub"

        client.cwd("/pub/sub")
        mock_ftp.cwd.assert_called_once_with("/pub/sub")

        client.mkdir("/pub/new")
        mock_ftp.mkd.assert_called_once_with("/pub/new")

        client.rmdir("/pub/new")
        mock_ftp.rmd.assert_called_once_with("/pub/new")

        client.delete("/pub/file.txt")
        mock_ftp.delete.assert_called_once_with("/pub/file.txt")

        client.rename("/pub/a.txt", "/pub/b.txt")
        mock_ftp.rename.assert_called_once_with("/pub/a.txt", "/pub/b.txt")


def test_cwd_wraps_permission_error():
    with patch("froot.domains.ad.proto.ftp_client.FTP") as mock_ftp_cls:
        mock_ftp = mock_ftp_cls.return_value
        mock_ftp.cwd.side_effect = error_perm("550 No such directory")
        client = FtpClient("10.0.0.5", _auth()).connect()

        with pytest.raises(FtpError, match="550"):
            client.cwd("/nope")


def test_shell_operations_require_connect_first():
    client = FtpClient("10.0.0.5", _auth())
    with pytest.raises(FtpError, match="not connected"):
        client.pwd()
    with pytest.raises(FtpError, match="not connected"):
        client.mkdir("/x")
