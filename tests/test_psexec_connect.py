"""PsexecClient.connect() — regression for the 'int' object has no attribute
'setTimeout' bug: calling dce.disconnect() right after the reachability
probe zeroed out DCERPCTransportFactory's own SMB connection (Impacket's
SMBTransport.disconnect() sets self.__smb_connection = 0 when it owns it),
so the later get_smb_connection() call returned 0 instead of a real
connection object. connect() must leave the dce connected."""
from unittest.mock import MagicMock, patch

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.psexec_client import PsexecClient


def test_connect_does_not_disconnect_the_dce_before_fetching_smb_connection():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)

    mock_smb = MagicMock()
    mock_dce = MagicMock()
    mock_transport = MagicMock()
    mock_transport.get_dce_rpc.return_value = mock_dce
    mock_transport.get_smb_connection.return_value = mock_smb

    with patch("froot.domains.ad.proto.psexec_client.transport.DCERPCTransportFactory", return_value=mock_transport):
        client.connect()

    mock_dce.connect.assert_called_once()
    mock_dce.disconnect.assert_not_called()
    mock_smb.setTimeout.assert_called_once_with(100000)


def test_exec_connects_and_closes_the_stdin_pipe_before_reading_the_main_reply():
    """Regression for the hang found in live testing: RemComSvc blocks
    internally (per Impacket's own psexec.py RemoteStdInPipe) until a
    client connects to its stdin pipe, before it ever runs the command or
    replies on the main pipe — so exec() must connect (and close, since
    there's no interactive input to send) that pipe before its
    readNamedPipe() on the main pipe, or that call hangs forever."""
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    client._smb.connectTree.return_value = 1
    client._smb.waitNamedPipe.return_value = None
    client._smb.openFile.return_value = 99
    client._smb.readNamedPipe.return_value = b""
    client._rpctransport = MagicMock()

    calls = []
    client._smb.waitNamedPipe.side_effect = lambda tid, pipe: calls.append(("wait", pipe))
    client._smb.openFile.side_effect = lambda *a, **k: calls.append(("open", a[1])) or 99
    client._smb.readNamedPipe.side_effect = lambda *a, **k: calls.append(("read-main", a[1])) or b""

    with patch("froot.domains.ad.proto.psexec_client.serviceinstall.ServiceInstall") as mock_install_cls, \
         patch("froot.domains.ad.proto.psexec_client._PipeReader"):
        mock_install = mock_install_cls.return_value
        mock_install.install.return_value = True

        client.exec("whoami")

    stdin_pipe = [pipe for action, pipe in calls if action == "wait" and "RemCom_stdin" in pipe]
    assert stdin_pipe, f"never connected to a RemCom_stdin pipe — calls were: {calls}"
    # The stdin connect+close must happen before the main pipe is read,
    # otherwise RemComSvc never gets the chance to unblock and reply.
    stdin_wait_index = calls.index(("wait", stdin_pipe[0]))
    main_read_index = next(i for i, c in enumerate(calls) if c[0] == "read-main")
    assert stdin_wait_index < main_read_index
    client._smb.closeFile.assert_called_once()
