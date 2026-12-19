"""CLI-level coverage for `froot smb`/`froot winrm`/`froot ftp`
(froot/domains/ad/cli/shells.py) — drives the interactive REPLs end-to-end
through the real CLI with a scripted stdin, mocking SmbClient/WinrmClient/
FtpClient the way test_ad_cli_commands.py mocks LdapClient for the other
leaf commands."""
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
            "-e", str(eng_path), "smb", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="C$\nls\nget loot.txt\nexit\n")

    assert result.exit_code == 0, result.output
    assert "loot.txt" in result.output
    instance.get_file.assert_called_once_with("C$", "\\loot.txt", "loot.txt")


def test_smb_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.SmbClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "smb", "not-in-scope.evil.com", "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_winrm_shell_runs_a_command_after_confirmation(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    probe = MagicMock(status_code=0, std_out="C:\\Users\\op", std_err="")
    whoami = MagicMock(status_code=0, std_out="lab\\op", std_err="")

    with patch("froot.domains.ad.cli.shells.WinrmClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.run_ps.side_effect = [probe, whoami]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "winrm", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="y\nwhoami\nexit\n")

    assert result.exit_code == 0, result.output
    assert "lab\\op" in result.output


def test_winrm_shell_aborted_on_declined_confirmation_never_connects(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.WinrmClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "winrm", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ], input="N\n")

    assert result.exit_code == 0, result.output
    assert "aborted" in result.output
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
            "-e", str(eng_path), "ftp", DC, "-u", "op", "-p", "x",
        ], input="ls\nget loot.txt\nexit\n")

    assert result.exit_code == 0, result.output
    assert "loot.txt" in result.output
    instance.get_file.assert_called_once_with("loot.txt", "loot.txt")


def test_ftp_shell_refuses_out_of_scope_target_without_connecting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.FtpClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "ftp", "not-in-scope.evil.com", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()
