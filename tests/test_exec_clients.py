"""Proto-level checks for smbexec/psexec/wmiexec/dcomexec clients that don't
need a live Windows target: output-reading helpers (mocking the SMB
connection the same way test_mssql_client.py mocks the TDS connection) and
the upfront validation each client does in __init__/connect() before ever
touching the network."""
from unittest.mock import MagicMock

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.dcomexec_client import DcomexecClient, DcomexecError
from froot.domains.ad.proto.smbexec_client import SmbexecClient, SmbexecError
from froot.domains.ad.proto.wmiexec_client import WmiexecClient, WmiexecError


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x", **kwargs)


def test_smbexec_read_output_retries_on_sharing_violation_then_succeeds():
    client = SmbexecClient("dc01", _auth(), share="C$")
    client._dce = MagicMock()
    client._smb = MagicMock()
    client._smb.getFile.side_effect = [Exception("STATUS_SHARING_VIOLATION"), None]

    def fake_get_file(share, name, cb):
        if client._smb.getFile.call_count < 2:
            raise Exception("STATUS_SHARING_VIOLATION")
        cb(b"hello\n")

    client._smb.getFile.side_effect = fake_get_file

    output = client._read_output("__out")

    assert output == "hello\n"
    client._smb.deleteFile.assert_called_once_with("C$", "__out")


def test_smbexec_read_output_raises_on_other_errors():
    client = SmbexecClient("dc01", _auth(), share="C$")
    client._smb = MagicMock()
    client._smb.getFile.side_effect = Exception("STATUS_ACCESS_DENIED")

    with pytest.raises(SmbexecError):
        client._read_output("__out")


def test_smbexec_exec_requires_connect_first():
    client = SmbexecClient("dc01", _auth())
    with pytest.raises(SmbexecError):
        client.exec("whoami")


def test_wmiexec_exec_requires_connect_first():
    client = WmiexecClient("dc01", _auth())
    with pytest.raises(WmiexecError):
        client.exec("whoami")


def test_dcomexec_rejects_kerberos_auth():
    with pytest.raises(DcomexecError):
        DcomexecClient("dc01", _auth(use_kerberos=True))


def test_dcomexec_rejects_unknown_object():
    with pytest.raises(DcomexecError):
        DcomexecClient("dc01", _auth(), dcom_object="not-a-real-object")


def test_dcomexec_bstr_arg_builds_variant_with_expected_shape():
    arg = DcomexecClient._bstr_arg("hello")
    assert arg["_varUnion"]["bstrVal"]["asData"] == "hello"


def test_dcomexec_exec_requires_connect_first():
    client = DcomexecClient("dc01", _auth())
    with pytest.raises(DcomexecError):
        client.exec("whoami")
