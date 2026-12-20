"""rpc.set-password / rpc.add-member — direct module tests (mocking
LdapClient) proving name resolution goes through a live LdapClient.resolve_dn()
call rather than the local graph db, plus a CLI pass through the renamed
leaf commands (set-password, add-member) under the renamed "rpc" group."""
import datetime as dt
from pathlib import Path
from unittest.mock import patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.core.module import ModuleContext
from froot.domains.ad.modules.rpc.add_group_member import AddGroupMemberModule
from froot.domains.ad.modules.rpc.set_password import SetPasswordModule
from froot.domains.ad.proto.auth import AuthContext

DC = "dc01.lab.local"


def _ctx(**params) -> ModuleContext:
    auth = AuthContext(username="lagertha", domain="valhalla.local", password="x")
    return ModuleContext(
        targets=[DC], params=params, auth=auth, store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_set_password_resolves_principal_live_not_from_graph():
    ctx = _ctx(principal="athelstan", new_password="themonk2")
    with patch("froot.domains.ad.modules.rpc.set_password.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.return_value = "CN=athelstan,OU=Vikings,DC=valhalla,DC=local"

        result = SetPasswordModule().run(ctx)

    instance.resolve_dn.assert_called_once_with("athelstan")
    instance.set_password.assert_called_once_with("CN=athelstan,OU=Vikings,DC=valhalla,DC=local", "themonk2")
    assert "athelstan" in result.findings[0].summary


def test_set_password_skips_resolution_when_principal_is_already_a_dn():
    ctx = _ctx(principal="CN=athelstan,OU=Vikings,DC=valhalla,DC=local", new_password="x")
    with patch("froot.domains.ad.modules.rpc.set_password.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance

        SetPasswordModule().run(ctx)

    instance.resolve_dn.assert_not_called()


def test_add_member_resolves_both_group_and_member_live():
    ctx = _ctx(group="Domain Admins", member="athelstan")
    with patch("froot.domains.ad.modules.rpc.add_group_member.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.side_effect = lambda name: f"CN={name},DC=valhalla,DC=local"

        result = AddGroupMemberModule().run(ctx)

    instance.add_group_member.assert_called_once_with(
        "CN=athelstan,DC=valhalla,DC=local", "CN=Domain Admins,DC=valhalla,DC=local",
    )
    assert "athelstan" in result.findings[0].summary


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


def test_set_password_leaf_command_is_named_set_password(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.rpc.set_password.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.return_value = "CN=athelstan,DC=valhalla,DC=local"

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "rpc", "set-password", "-i", DC,
            "--principal", "athelstan", "--new-password", "x",
            "-d", "valhalla.local", "-u", "lagertha", "-p", "y",
        ])

    assert result.exit_code == 0, result.output
    assert "Proceed?" not in result.output
    assert "reset password" in result.output


def test_add_member_leaf_command_is_named_add_member(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.rpc.add_group_member.LdapClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.resolve_dn.side_effect = lambda name: f"CN={name},DC=valhalla,DC=local"

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "rpc", "add-member", "-i", DC,
            "--group", "Domain Admins", "--member", "athelstan",
            "-d", "valhalla.local", "-u", "lagertha", "-p", "y",
        ])

    assert result.exit_code == 0, result.output
    assert "added" in result.output
