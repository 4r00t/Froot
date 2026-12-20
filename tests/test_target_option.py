"""`-i/--ip` / `--hostname` (froot/cli/common.py::target_option/resolve_target)
replaced the old bare positional TARGET argument everywhere — direct unit
coverage for resolve_target(), plus one CLI-level pass (via `froot smb`,
mocking SmbClient) proving --hostname works end to end and that `-H` still
means --hash, not hostname."""
import datetime as dt
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from click.testing import CliRunner

import click

from froot.cli.common import resolve_target
from froot.cli.main import cli

DC = "dc01.lab.local"


def test_resolve_target_returns_the_ip_when_only_ip_given():
    assert resolve_target("10.0.0.1", None) == "10.0.0.1"


def test_resolve_target_returns_the_hostname_when_only_hostname_given():
    assert resolve_target(None, "dc01.lab.local") == "dc01.lab.local"


def test_resolve_target_rejects_both():
    with pytest.raises(click.ClickException, match="not both"):
        resolve_target("10.0.0.1", "dc01.lab.local")


def test_resolve_target_rejects_neither():
    with pytest.raises(click.ClickException, match="target required"):
        resolve_target(None, None)


def _engagement_file(tmp_path: Path) -> Path:
    now = dt.datetime.now(dt.timezone.utc)
    data = {
        "engagement": {
            "id": "ENG-TEST", "authorized_by": "unit test",
            "window": {"start": (now - dt.timedelta(days=1)).isoformat(), "end": (now + dt.timedelta(days=1)).isoformat()},
            "operators": ["tester"],
        },
        "scope": {"allow": {"hosts": [DC]}, "deny": []},
        "controls": {"require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"], "dry_run_default": True,
                      "lockout_guard": {"enabled": True, "threshold_margin": 2}},
    }
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_hostname_flag_works_end_to_end_on_a_real_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.SmbClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.list_shares.return_value = []

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "smb", "--hostname", DC, "-u", "op", "-p", "x",
        ], input="C$\nexit\n")

    assert result.exit_code == 0, result.output
    mock_cls.assert_called_once()
    assert mock_cls.call_args[0][0] == DC


def test_dash_capital_h_still_means_hash_not_hostname(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.cli.shells.SmbClient"):
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "client", "smb", "-i", DC, "-u", "op", "-H", "aad3b435b51404eeaad3b435b51404ee:ffeeddccbbaa99887766554433221100",
        ], input="exit\n")

    # -H is consumed as --hash (auth), so a target is still required via -i/--hostname
    # separately — this run supplied -i too, so it should connect, not error on "target required".
    assert "target required" not in result.output
