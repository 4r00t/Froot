"""kerberos.as-reproasting / kerberos.kerberoasting — module-level tests
mocking LdapClient (the LDAP sweep for candidates) and kerberos_client (the
actual AS-REQ/TGS-REQ exchange), plus a CLI pass through the `kerberos`
group leaf commands."""
import datetime as dt
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from click.testing import CliRunner

from froot.cli.main import cli
from froot.core.module import ModuleContext
from froot.domains.ad.modules.kerberos.as_reproasting import AsRepRoastingModule
from froot.domains.ad.modules.kerberos.kerberoasting import KerberoastingModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.kerberos_client import KerberosRoastError
from froot.domains.ad.proto.ldap_client import LdapSearchResult

DC = "dc01.valhalla.local"


def _ctx(**params) -> ModuleContext:
    auth = AuthContext(username="helga", domain="valhalla.local", password="x")
    return ModuleContext(
        targets=[DC], params=params, auth=auth, store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_as_reproasting_sweeps_ldap_then_roasts_each_candidate():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.as_reproasting.LdapClient") as mock_ldap_cls, \
         patch("froot.domains.ad.modules.kerberos.as_reproasting.asrep_roast_hash") as mock_roast:
        instance = mock_ldap_cls.return_value
        instance.connect.return_value = instance
        instance.search.return_value = [LdapSearchResult(dn="CN=athelstan,DC=valhalla,DC=local",
                                                           attributes={"sAMAccountName": "athelstan"})]
        mock_roast.return_value = "$krb5asrep$23$athelstan@VALHALLA.LOCAL:deadbeef$cafebabe"

        result = AsRepRoastingModule().run(ctx)

    mock_roast.assert_called_once_with(DC, ctx.auth, "athelstan")
    assert len(result.findings) == 1
    assert "athelstan" in result.findings[0].summary
    assert result.findings[0].data["hash"].startswith("$krb5asrep$")


def test_as_reproasting_user_option_skips_the_ldap_sweep():
    ctx = _ctx(user="athelstan")
    with patch("froot.domains.ad.modules.kerberos.as_reproasting.LdapClient") as mock_ldap_cls, \
         patch("froot.domains.ad.modules.kerberos.as_reproasting.asrep_roast_hash") as mock_roast:
        mock_roast.return_value = "$krb5asrep$23$athelstan@VALHALLA.LOCAL:deadbeef$cafebabe"

        AsRepRoastingModule().run(ctx)

    mock_ldap_cls.assert_not_called()
    mock_roast.assert_called_once_with(DC, ctx.auth, "athelstan")


def test_as_reproasting_reports_non_roastable_accounts_without_crashing():
    ctx = _ctx(user="ragnar")
    with patch("froot.domains.ad.modules.kerberos.as_reproasting.asrep_roast_hash") as mock_roast:
        mock_roast.side_effect = KerberosRoastError("preauth required")

        result = AsRepRoastingModule().run(ctx)

    assert len(result.findings) == 1
    assert "not roastable" in result.findings[0].summary


def test_kerberoasting_sweeps_ldap_then_roasts_each_spn():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.kerberoasting.LdapClient") as mock_ldap_cls, \
         patch("froot.domains.ad.modules.kerberos.kerberoasting.kerberoast_hash") as mock_roast:
        instance = mock_ldap_cls.return_value
        instance.connect.return_value = instance
        instance.search.return_value = [LdapSearchResult(
            dn="CN=svc_sql,DC=valhalla,DC=local",
            attributes={"sAMAccountName": "svc_sql", "servicePrincipalName": ["MSSQLSvc/dc01:1433"]},
        )]
        mock_roast.return_value = "$krb5tgs$23$*svc_sql$VALHALLA.LOCAL$MSSQLSvc/dc01~1433*$deadbeef$cafebabe"

        result = KerberoastingModule().run(ctx)

    mock_roast.assert_called_once_with(DC, ctx.auth, "svc_sql", "MSSQLSvc/dc01:1433")
    assert len(result.findings) == 1
    assert "svc_sql" in result.findings[0].summary
    assert result.findings[0].data["spn"] == "MSSQLSvc/dc01:1433"


def test_kerberoasting_reports_failures_without_crashing():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.kerberoasting.LdapClient") as mock_ldap_cls, \
         patch("froot.domains.ad.modules.kerberos.kerberoasting.kerberoast_hash") as mock_roast:
        instance = mock_ldap_cls.return_value
        instance.connect.return_value = instance
        instance.search.return_value = [LdapSearchResult(
            dn="CN=svc_sql,DC=valhalla,DC=local",
            attributes={"sAMAccountName": "svc_sql", "servicePrincipalName": ["MSSQLSvc/dc01:1433"]},
        )]
        mock_roast.side_effect = KerberosRoastError("failed to get a TGS")

        result = KerberoastingModule().run(ctx)

    assert len(result.findings) == 1
    assert "failed to get a TGS" in result.findings[0].summary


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


def test_as_reproasting_leaf_command_is_under_the_kerberos_group(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.kerberos.as_reproasting.asrep_roast_hash") as mock_roast:
        mock_roast.return_value = "$krb5asrep$23$athelstan@VALHALLA.LOCAL:deadbeef$cafebabe"

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "kerberos", "as-reproasting", "-i", DC, "--user", "athelstan",
            "-d", "valhalla.local", "-u", "helga", "-p", "y",
        ])

    assert result.exit_code == 0, result.output
    assert "krb5asrep" in result.output


def test_kerberoasting_leaf_command_is_under_the_kerberos_group(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng_path = _engagement_file(tmp_path)

    with patch("froot.domains.ad.modules.kerberos.kerberoasting.LdapClient") as mock_ldap_cls, \
         patch("froot.domains.ad.modules.kerberos.kerberoasting.kerberoast_hash") as mock_roast:
        instance = mock_ldap_cls.return_value
        instance.connect.return_value = instance
        instance.search.return_value = [LdapSearchResult(
            dn="CN=svc_sql,DC=valhalla,DC=local",
            attributes={"sAMAccountName": "svc_sql", "servicePrincipalName": ["MSSQLSvc/dc01:1433"]},
        )]
        mock_roast.return_value = "$krb5tgs$23$*svc_sql$VALHALLA.LOCAL$MSSQLSvc/dc01~1433*$deadbeef$cafebabe"

        result = CliRunner().invoke(cli, [
            "-e", str(eng_path), "kerberos", "kerberoasting", "-i", DC,
            "-d", "valhalla.local", "-u", "helga", "-p", "y",
        ])

    assert result.exit_code == 0, result.output
    assert "krb5tgs" in result.output
