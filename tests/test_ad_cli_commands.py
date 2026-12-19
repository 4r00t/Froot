"""CLI-level coverage for the AD domain's command wiring
(froot/domains/ad/cli/commands.py) — the phase-group leaf/`all` commands
and the `ldap`/`acl`/`adcs` utility groups never had a CliRunner test
before this (only `enum collect-bloodhound` did, in
test_collect_bloodhound_cli.py), including through the AD/web domain
split: this proves `register(cli)` actually wires real registered modules
into real, runnable commands end-to-end.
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
            "-e", str(eng_path), "enum", "ldap-users", DC, "-d", "lab.local", "-u", "op", "-p", "x",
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
            "-e", str(eng_path), "enum", "ldap-users", "not-in-scope.evil.com",
            "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code != 0
    mock_cls.assert_not_called()


def test_all_command_runs_every_read_only_module_in_the_phase(tmp_path, monkeypatch):
    """froot recon all — only recon.domain is registered in Phase.RECON, so
    this is the simplest phase to exercise run_group_all() through the real
    CLI without mocking five different clients at once."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    rootdse = {"defaultNamingContext": ["DC=lab,DC=local"]}
    with patch("froot.domains.ad.modules.recon.domain.LdapClient") as mock_cls:
        mock_cls.return_value.connect.return_value.rootdse.return_value = rootdse
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "recon", "all", DC, "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert "recon.domain" in result.output


def test_ldap_query_utility_command_runs_a_raw_filter(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    results = [LdapSearchResult(dn="CN=victim,DC=lab,DC=local", attributes={"sAMAccountName": "victim"})]
    with patch("froot.domains.ad.cli.commands.LdapClient") as mock_cls:
        mock_cls.return_value.connect.return_value.search.return_value = results
        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "ldap", "query", DC, "--filter", "(objectClass=user)",
            "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert "victim" in result.output


def test_acl_from_and_to_query_the_populated_graph(tmp_path, monkeypatch):
    """froot acl from/to read straight off state.graph — no network client
    involved, so this seeds the graph db file directly rather than mocking
    LDAP, then runs the CLI against that same file."""
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    from froot.model.graph import Edge, Node, NodeKind
    graph_db = tmp_path / ".froot"
    graph_db.mkdir()
    graph = GraphStore(str(graph_db / "graph.db"))
    graph.upsert_node(Node(id="S-1-1", kind=NodeKind.USER, name="ragnar"))
    graph.upsert_node(Node(id="S-1-2", kind=NodeKind.USER, name="victim"))
    graph.upsert_edge(Edge(source="S-1-1", target="S-1-2", kind="GenericAll"))

    from_result = CliRunner().invoke(cli, ["-e", str(eng_path), "acl", "from", "ragnar"])
    assert from_result.exit_code == 0, from_result.output
    assert "GenericAll" in from_result.output
    assert "victim" in from_result.output

    to_result = CliRunner().invoke(cli, ["-e", str(eng_path), "acl", "to", "victim"])
    assert to_result.exit_code == 0, to_result.output
    assert "ragnar" in to_result.output


def test_acl_from_path_reports_no_path_found_when_disconnected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    from froot.model.graph import Node, NodeKind
    graph_db = tmp_path / ".froot"
    graph_db.mkdir()
    graph = GraphStore(str(graph_db / "graph.db"))
    graph.upsert_node(Node(id="S-1-1", kind=NodeKind.USER, name="ragnar"))
    graph.upsert_node(Node(id="S-1-2", kind=NodeKind.USER, name="victim"))

    result = CliRunner().invoke(
        cli, ["-e", str(eng_path), "acl", "from", "ragnar", "--to", "victim", "--path"]
    )
    assert result.exit_code == 0, result.output
    assert "no path found" in result.output


def test_adcs_find_requires_in_scope_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    ok = CliRunner().invoke(cli, [
        "-e", str(eng_path), "adcs", "find", DC, "-d", "lab.local", "-u", "op", "-p", "x",
    ])
    assert ok.exit_code == 0, ok.output
    assert "not yet implemented" in ok.output

    refused = CliRunner().invoke(cli, [
        "-e", str(eng_path), "adcs", "find", "not-in-scope.evil.com", "-d", "lab.local", "-u", "op", "-p", "x",
    ])
    assert refused.exit_code != 0
