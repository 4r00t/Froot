"""enum.ftp.shares — direct module test (mocks FtpClient) the way
test_enum_graph_integration.py exercises LDAP modules directly, plus one
CLI-level pass through the real `froot enum ftp-shares` command."""
import datetime as dt
from pathlib import Path
from unittest.mock import patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.core.module import ModuleContext
from froot.domains.ad.modules.enum.ftp_shares import FtpSharesModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ftp_client import FtpEntry

DC = "ftp01.lab.local"


def _ctx(**auth_overrides) -> ModuleContext:
    defaults = dict(username="operator", domain="lab.local", password="x")
    defaults.update(auth_overrides)
    auth = AuthContext(**defaults)
    return ModuleContext(
        targets=[DC], params={"path": "/"}, auth=auth, store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_run_reports_banner_and_listing():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.enum.ftp_shares.FtpClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.welcome.return_value = "220 lab FTP ready"
        instance.list_dir.return_value = [FtpEntry(name="pub", is_dir=True), FtpEntry(name="readme.txt", is_dir=False)]

        result = FtpSharesModule().run(ctx)

    summaries = [f.summary for f in result.findings]
    assert any("220 lab FTP ready" in s for s in summaries)
    assert any("[dir] pub" in s for s in summaries)
    assert any("readme.txt" in s and "[dir]" not in s for s in summaries)
    assert not any("anonymous" in s for s in summaries)


def test_run_flags_successful_anonymous_login():
    ctx = _ctx(username="", password=None, anonymous=True)
    with patch("froot.domains.ad.modules.enum.ftp_shares.FtpClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.welcome.return_value = "220 lab FTP ready"
        instance.list_dir.return_value = []

        result = FtpSharesModule().run(ctx)

    summaries = [f.summary for f in result.findings]
    assert any("anonymous login succeeded" in s for s in summaries)
    assert any("is empty" in s for s in summaries)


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


def test_ftp_shares_leaf_command_runs_end_to_end(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.enum.ftp_shares.FtpClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.welcome.return_value = "220 lab FTP ready"
        instance.list_dir.return_value = [FtpEntry(name="readme.txt", is_dir=False)]

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "enum", "ftp-shares", "-i", DC, "--no-pass",
        ])

    assert result.exit_code == 0, result.output
    assert "readme.txt" in result.output
    assert "anonymous login succeeded" in result.output
