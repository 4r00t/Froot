"""PsexecClient — connect()/exec() regressions found live against GOAD
(the 'int' object has no attribute 'setTimeout' bug, and the hang caused
by never connecting RemComSvc's stdin pipe), plus the interactive-shell
methods (open_shell/send_line/close_shell, and the _ShellOutputPipe
live-streaming reader) that back `froot psexec` — including the "polling
with a sleep after every line" design that turned out to be unusably
slow and was replaced with background threads that print the instant
data arrives."""
from unittest.mock import MagicMock, patch

import pytest

from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.psexec_client import PsexecClient, PsexecError, _RemComResponse, _ShellOutputPipe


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


def test_open_shell_connects_stdin_but_leaves_it_open():
    """Unlike exec(), open_shell() must NOT close the stdin pipe — the
    whole point of the interactive shell is writing to it later via
    send_line()."""
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    client._smb.connectTree.return_value = 1
    client._smb.openFile.return_value = 99
    client._rpctransport = MagicMock()

    with patch("froot.domains.ad.proto.psexec_client.serviceinstall.ServiceInstall") as mock_install_cls, \
         patch("froot.domains.ad.proto.psexec_client._ShellOutputPipe"):
        mock_install_cls.return_value.install.return_value = True
        client.open_shell()

    client._smb.closeFile.assert_not_called()
    assert client._stdin_fid == 99
    assert client._last_sent == [b""]


def test_open_shell_starts_live_streaming_readers_not_buffered_ones():
    """The first cut used the buffered _PipeReader (poll + sleep) for the
    interactive shell too, which is exactly what made it slow — open_shell()
    must use _ShellOutputPipe (prints as data arrives) instead."""
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    client._smb.connectTree.return_value = 1
    client._smb.openFile.return_value = 99
    client._rpctransport = MagicMock()

    with patch("froot.domains.ad.proto.psexec_client.serviceinstall.ServiceInstall") as mock_install_cls, \
         patch("froot.domains.ad.proto.psexec_client._ShellOutputPipe") as mock_reader_cls:
        mock_install_cls.return_value.install.return_value = True
        client.open_shell()

    assert mock_reader_cls.call_count == 2
    assert client._stdout_pipe is mock_reader_cls.return_value
    mock_reader_cls.return_value.start.assert_called()


def test_send_line_writes_crlf_terminated_bytes_and_records_last_sent():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    client._tid = 1
    client._stdin_fid = 99
    client._last_sent = [b""]

    client.send_line("whoami")

    client._smb.writeFile.assert_called_once_with(1, 99, b"whoami\r\n")
    assert client._last_sent[0] == b"whoami\r\n"


def test_send_line_without_open_shell_raises():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    with pytest.raises(PsexecError, match="no shell open"):
        client.send_line("whoami")


def test_shell_output_pipe_prints_data_and_swallows_exact_echo(capsys):
    """RemCom's cmd.exe reflects back exactly what we just wrote to its
    stdin (it's a redirected pipe, not a real console) — the first chunk
    matching `last_sent` verbatim must be dropped, not printed, and
    `last_sent` cleared afterward so later output isn't filtered too."""
    rpctransport = MagicMock()
    last_sent = [b"whoami\r\n"]
    reader = _ShellOutputPipe(rpctransport, r"\RemCom_stdoutABCD1234", last_sent)

    server = MagicMock()
    server.readFile.side_effect = [b"whoami\r\n", b"nt authority\\system\r\n", b""]

    with patch("froot.domains.ad.proto.psexec_client._open_reader_connection", return_value=(server, 1, 99)):
        reader.run()

    captured = capsys.readouterr()
    assert captured.out == "nt authority\\system\r\n"
    assert last_sent[0] == b""


def test_close_shell_closes_stdin_reads_main_pipe_and_uninstalls():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    install = client._install = MagicMock()
    client._tid = 1
    client._fid_main = 2
    client._stdin_fid = 99
    client._stdout_pipe = MagicMock()
    client._stderr_pipe = MagicMock()

    reply = _RemComResponse()
    reply["ErrorCode"] = 0
    reply["ReturnCode"] = 1
    client._smb.readNamedPipe.return_value = reply.getData()

    result = client.close_shell()

    client._smb.closeFile.assert_called_once_with(1, 99)
    install.uninstall.assert_called_once()
    assert result.return_code == 1
    assert client._install is None
    assert client._stdin_fid is None


def test_close_shell_without_open_shell_raises():
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    with pytest.raises(PsexecError, match="no shell open"):
        client.close_shell()


def test_close_cleans_up_a_still_open_shell():
    """If the caller never called close_shell() (e.g. an exception or
    Ctrl-C mid-session), close() must still uninstall the service rather
    than leaving it behind on the target."""
    auth = AuthContext(username="administrator", domain="valhalla.local", password="x")
    client = PsexecClient("dc01", auth)
    client._smb = MagicMock()
    install = client._install = MagicMock()

    client.close()

    install.uninstall.assert_called_once()
