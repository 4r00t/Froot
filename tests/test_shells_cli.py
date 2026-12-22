"""CLI-level coverage for `froot smb`/`froot winrm`/`froot ftp`/
`froot rpcclient`/`froot mssql` (froot/domains/ad/cli/shells.py) — drives
the interactive REPLs end-to-end through the real CLI with a scripted
stdin, mocking SmbClient/WinrmClient/FtpClient/RpcClient/MssqlClient the
way test_ad_cli_commands.py mocks LdapClient for the other leaf commands.
`mssql` mocks SQLSHELL too, since it hands off to Impacket's own cmd.Cmd
rather than a REPL of our own."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli

DC = "dc01.lab.local"


def _engagement_file(tmp_path: Path) -> Path:
    now = dt.datetime.now(dt.timezone.utc)
    data = {
        "engagement": {
            "id": "ENG-TEST", "authorized_by": "unit test",
            "window": {
                "start": (now - dt.timedelta(days=1)).isoformat(),
                "end": (now + dt.timedelta(days=1)).isoformat(),
            },
            "operators": ["tester"],
        },
        "scope": {"allow": {"hosts": [DC]}, "deny": []},
        "controls": {"require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"], "dry_run_default": True,
                      "lockout_guard": {"enabled": True, "threshold_margin": 2}},
    }
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


@dataclass
class _Share:
    name: str
    remark: str
    is_special: bool = False


def test_smb_shell_picks_a_share_lists_and_downloads(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.SmbClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.list_shares.return_value = [_Share("C$", "Default share")]
        instance.list_dir.return_value = ["loot.txt", ".", ".."]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "smb", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="C$\nls\nget loot.txt\nexit\n")

    assert result.exit_code == 0, result.output
    assert "loot.txt" in result.output
    instance.get_file.assert_called_once_with("C$", "\\loot.txt", "loot.txt")


def test_smb_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.SmbClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "smb", "-i", "not-in-scope.evil.com", "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_winrm_shell_runs_a_command_without_prompting(tmp_path, monkeypatch):
    """STATE_CHANGING actions execute immediately, no confirmation prompt —
    explicit instruction after the engine-level confirm gate was also
    dropped (see interactive_confirm in cli/common.py)."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    probe = MagicMock(status_code=0, std_out="C:\\Users\\op", std_err="")
    whoami = MagicMock(status_code=0, std_out="lab\\op", std_err="")

    with patch("froot.domains.ad.cli.shells.WinrmClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.run_ps.side_effect = [probe, whoami]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "winrm", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="whoami\nexit\n")

    assert result.exit_code == 0, result.output
    assert "lab\\op" in result.output
    mock_cls.assert_called_once()
    # One audit line per typed command would read as noise in an
    # interactive shell — only the "session-opened" record (at connect
    # time) should ever print, not a second one after "whoami".
    assert result.output.count("winrm.shell") == 1


def test_decode_winrm_stderr_passes_through_plain_text():
    from froot.domains.ad.cli.shells import _decode_winrm_stderr

    assert _decode_winrm_stderr("boom") == "boom"


def test_decode_winrm_stderr_drops_progress_only_clixml():
    from froot.domains.ad.cli.shells import _decode_winrm_stderr

    clixml = (
        '#< CLIXML\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
        '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN>'
        '<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for first use.</AV>'
        '<AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>'
    )
    assert _decode_winrm_stderr(clixml) == ""


def test_decode_winrm_stderr_extracts_error_stream_and_unescapes_control_chars():
    from froot.domains.ad.cli.shells import _decode_winrm_stderr

    clixml = (
        '#< CLIXML\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
        '<S S="Error">whoami : command not found_x000D__x000A_</S>'
        '<S S="Error">at line:1</S></Objs>'
    )
    assert _decode_winrm_stderr(clixml) == "whoami : command not found\r\nat line:1"


def test_winrm_shell_suppresses_progress_only_clixml_noise(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    clixml_progress = (
        '#< CLIXML\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
        '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN>'
        '<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for first use.</AV>'
        '<AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>'
    )
    probe = MagicMock(status_code=0, std_out="C:\\Users\\op", std_err="")
    cd_result = MagicMock(status_code=0, std_out="", std_err=clixml_progress)
    where = MagicMock(status_code=0, std_out="C:\\", std_err="")

    with patch("froot.domains.ad.cli.shells.WinrmClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.run_ps.side_effect = [probe, cd_result, where]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "winrm", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="cd ..\nexit\n")

    assert result.exit_code == 0, result.output
    assert "CLIXML" not in result.output
    assert "Preparing modules" not in result.output


def test_psexec_shell_opens_sends_a_line_and_closes(tmp_path, monkeypatch):
    """Output printing is PsexecClient's own job now (background threads
    writing straight to stdout — see test_psexec_client.py), not
    something the CLI loop polls for, so this only checks the call
    sequence: open, one send_line per typed command, close on 'exit'."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    from froot.domains.ad.proto.psexec_client import ExecResult

    with patch("froot.domains.ad.cli.shells.PsexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.close_shell.return_value = ExecResult(output="", error_code=0, return_code=0)

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "psexec", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="whoami\nexit\n")

    assert result.exit_code == 0, result.output
    assert "shell closed" in result.output
    instance.open_shell.assert_called_once()
    instance.send_line.assert_called_once_with("whoami")
    instance.close_shell.assert_called_once()
    instance.close.assert_called_once()


def test_psexec_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.PsexecClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "psexec", "-i", "not-in-scope.evil.com", "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_ftp_shell_lists_and_downloads(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    from froot.domains.ad.proto.ftp_client import FtpEntry

    with patch("froot.domains.ad.cli.shells.FtpClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.welcome.return_value = "220 lab FTP ready"
        instance.pwd.return_value = "/"
        instance.list_dir.return_value = [FtpEntry(name="loot.txt", is_dir=False)]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "ftp", "-i", DC, "-u", "op", "-p", "x",
        ], input="ls\nget loot.txt\nexit\n")

    assert result.exit_code == 0, result.output
    assert "loot.txt" in result.output
    instance.get_file.assert_called_once_with("loot.txt", "loot.txt")


def test_ftp_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.FtpClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "ftp", "-i", "not-in-scope.evil.com", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_rpcclient_shell_runs_srvinfo_and_queryuser(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    from froot.domains.ad.proto.rpc_client import RpcUserInfo

    with patch("froot.domains.ad.cli.shells.RpcClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.srvinfo.return_value = {"name": "DC01", "comment": "", "version": "10.0"}
        instance.queryuser.return_value = RpcUserInfo(
            rid=1104, username="athelstan", full_name="Athelstan the Monk", comment="",
            user_account_control=512, bad_password_count=0, logon_count=3,
        )

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "rpcclient", "-i", DC, "-d", "valhalla.local", "-u", "op", "-p", "x",
        ], input="srvinfo\nqueryuser athelstan\nexit\n")

    assert result.exit_code == 0, result.output
    assert "DC01" in result.output
    assert "athelstan" in result.output
    instance.queryuser.assert_called_once_with("athelstan")


def test_rpcclient_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.RpcClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "rpcclient", "-i", "not-in-scope.evil.com", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_mssql_shell_connects_then_hands_off_to_sqlshell(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.MssqlClient") as mock_cls, \
         patch("froot.domains.ad.cli.shells.SQLSHELL") as mock_shell_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.conn = MagicMock()

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "mssql", "-i", DC, "--db", "master",
            "-d", "lab.local", "-u", "sa", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    instance.connect.assert_called_once_with(windows_auth=False)
    mock_shell_cls.assert_called_once_with(instance.conn, False)
    mock_shell_cls.return_value.cmdloop.assert_called_once()
    instance.close.assert_called_once()


def test_mssql_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.MssqlClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "mssql", "-i", "not-in-scope.evil.com", "-u", "sa", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()
