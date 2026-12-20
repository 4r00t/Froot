"""CLI-level coverage for the AD domain's command wiring
(froot/domains/ad/cli/commands.py) — the phase-group leaf/`all` commands
and the `ldap`/`adcs` utility groups never had a CliRunner test before this
(only `enum collect-bloodhound` did, in test_collect_bloodhound_cli.py),
including through the AD/web domain split: this proves `register(cli)`
actually wires real registered modules into real, runnable commands
end-to-end.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path
from unittest.mock import patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.domains.ad.proto.ldap_client import LdapSearchResult
from froot.model.graph import GraphStore

DC = "dc01.lab.local"


def _engagement_file(tmp_path: Path, **scope_overrides) -> Path:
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
    data["scope"].update(scope_overrides)
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_leaf_command_for_a_real_registered_module_runs_end_to_end(tmp_path, monkeypatch):
    """froot enum ldap-users <target> -u -p ... — proves the dynamic
    per-phase leaf-command builder (_make_leaf_command) still produces a
    working command for a real Module after the AD/web split moved it out
    of froot/cli/main.py."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    results = [LdapSearchResult(
        dn="CN=victim,DC=lab,DC=local",
        attributes={"sAMAccountName": "victim", "objectSid": "S-1-5-21-1-1-1-2001"},
    )]

    with patch("froot.domains.ad.modules.enum.ldap_users.LdapClient") as mock_cls:
        mock_cls.return_value.connect.return_value.search.return_value = results
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "enum", "ldap-users", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert "victim" in result.output

    graph = GraphStore(str(tmp_path / ".froot" / "graph.db"))
    assert graph.find_node_by_name("victim") is not None


def test_leaf_command_on_out_of_scope_target_is_refused_not_executed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.enum.ldap_users.LdapClient") as mock_cls:
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "enum", "ldap-users", "-i", "not-in-scope.evil.com",
            "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_all_command_runs_every_read_only_module_in_the_phase(tmp_path, monkeypatch):
    """froot enum all with only enum.ldap.users registered reachable (its
    LdapClient mocked) still runs end-to-end through the real CLI —
    run_group_all()'s own eligibility logic has dedicated coverage in
    tests/test_engine.py; this just proves the CLI wiring invokes it."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    results = [LdapSearchResult(dn="CN=victim,DC=lab,DC=local", attributes={"sAMAccountName": "victim"})]
    with patch("froot.domains.ad.modules.enum.ldap_users.LdapClient") as users_cls, \
         patch("froot.domains.ad.modules.enum.ldap_groups.LdapClient") as groups_cls, \
         patch("froot.domains.ad.modules.enum.ldap_computers.LdapClient") as computers_cls, \
         patch("froot.domains.ad.modules.enum.smb_shares.SmbClient") as smb_cls:
        users_cls.return_value.connect.return_value.search.return_value = results
        groups_cls.return_value.connect.return_value.search.return_value = []
        computers_cls.return_value.connect.return_value.search.return_value = []
        smb_cls.return_value.connect.return_value.list_shares.return_value = []
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "enum", "all", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert "enum.ldap.users" in result.output


def test_ldap_query_utility_command_runs_a_raw_filter(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    results = [LdapSearchResult(dn="CN=victim,DC=lab,DC=local", attributes={"sAMAccountName": "victim"})]
    with patch("froot.domains.ad.cli.commands.LdapClient") as mock_cls:
        mock_cls.return_value.connect.return_value.search.return_value = results
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "ldap", "query", "-i", DC, "--filter", "(objectClass=user)",
            "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert "victim" in result.output


def test_adcs_find_requires_in_scope_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    ok = CliRunner().invoke(cli, [
        "-e", str(eng_path), "adcs", "find", "-i", DC, "-d", "lab.local", "-u", "op", "-p", "x",
    ])
    assert ok.exit_code == 0, ok.output
    assert "not yet implemented" in ok.output

    refused = CliRunner().invoke(cli, [
        "-e", str(eng_path), "adcs", "find", "-i", "not-in-scope.evil.com", "-d", "lab.local", "-u", "op", "-p", "x",
    ])
    assert refused.exit_code != 0
