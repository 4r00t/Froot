"""Tests for `froot enum collect-bloodhound`: a one-shot CLI invocation that
collects fresh via a single generic LDAP sweep (froot/model/bloodhound_collect.py)
into a throwaway in-memory graph and writes a BloodHound CE ingest zip
directly, touching no persisted graph-db state — the fix for a `graph
export-bloodhound` command that kept serving stale pre-shutdown data after a
lab was restarted.
"""
import datetime as dt
from pathlib import Path
from unittest.mock import patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.model.graph import GraphStore

DOMAIN_ROOT_DN = "DC=lab,DC=local"
USER_DN = "CN=victim,DC=lab,DC=local"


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
        "scope": {"allow": {"hosts": ["dc01.lab.local"]}, "deny": []},
        "controls": {"require_confirmation_for": ["STATE_CHANGING", "DESTRUCTIVE"], "dry_run_default": True,
                      "lockout_guard": {"enabled": True, "threshold_margin": 2}},
    }
    path = tmp_path / "eng.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_collect_bloodhound_writes_zip_without_touching_graph_db(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)
    output_zip = tmp_path / "out.zip"

    rows = [
        (DOMAIN_ROOT_DN, {"objectClass": ["top", "domain", "domainDNS"], "distinguishedName": DOMAIN_ROOT_DN}, b""),
        (USER_DN, {"sAMAccountName": "victim", "sAMAccountType": 805306368, "objectClass": ["top", "person", "user"],
                   "objectSid": "S-1-5-21-1-1-1-2000", "distinguishedName": USER_DN}, b""),
    ]

    with patch("froot.domains.ad.model.bloodhound_collect.LdapClient") as mock_cls:
        conn = mock_cls.return_value.connect.return_value
        conn.base_dn = DOMAIN_ROOT_DN
        conn.search_full.return_value = rows

        runner = CliRunner()
        result = runner.invoke(cli, [
            "-e", str(eng_path), "enum", "collect-bloodhound",
            "--zip", str(output_zip), "-i", "dc01.lab.local", "-d", "lab.local", "-u", "op", "-p", "x",
        ])

    assert result.exit_code == 0, result.output
    assert output_zip.exists()
    assert "collected fresh, nothing saved to disk" in result.output

    # The persistent store file itself always exists (every `froot`
    # invocation initializes it via build_state()), but collect-bloodhound
    # must never have written the collected user/group/computer/ACL data
    # into it — that's the whole point of using a throwaway in-memory graph.
    persistent_graph_db = tmp_path / ".froot" / "graph.db"
    assert persistent_graph_db.exists()
    persistent_graph = GraphStore(str(persistent_graph_db))
    assert persistent_graph.node_count() == 0
    assert persistent_graph.edge_count() == 0
