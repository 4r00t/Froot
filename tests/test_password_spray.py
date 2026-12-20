"""check_password() (froot/domains/ad/proto/kerberos_client.py) — mocks
getKerberosTGT/KerberosError the same way test_kerberos_client.py does —
and kerberos.password-spray (mocking check_password, same approach as
test_kerberos_modules.py)."""
from pathlib import Path
from unittest.mock import patch

import pytest

from froot.core.module import ModuleContext
from froot.domains.ad.modules.kerberos.password_spray import PasswordSprayModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.kerberos_client import KerberosRoastError, SprayResult, check_password


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="ragnar", domain="valhalla.local", password="hunter2", **kwargs)


def test_check_password_returns_valid_on_successful_tgt():
    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.return_value = ("tgt", "cipher", "key", "session-key")
        result = check_password("dc01", "valhalla.local", None, "ragnar", "hunter2")
    assert result == SprayResult("ragnar", valid=True)


def test_check_password_reports_wrong_password():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=24)  # KDC_ERR_PREAUTH_FAILED
        result = check_password("dc01", "valhalla.local", None, "ragnar", "wrong")
    assert result.valid is False
    assert result.locked_out is False
    assert "wrong password" in result.note


def test_check_password_reports_no_such_user():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=6)  # KDC_ERR_C_PRINCIPAL_UNKNOWN
        result = check_password("dc01", "valhalla.local", None, "nobody", "x")
    assert result.valid is False
    assert "no such user" in result.note


def test_check_password_reports_locked_out():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=18)  # KDC_ERR_CLIENT_REVOKED
        result = check_password("dc01", "valhalla.local", None, "floki", "x")
    assert result.locked_out is True


def test_check_password_wraps_unexpected_kerberos_errors():
    from impacket.krb5.kerberosv5 import KerberosError

    with patch("froot.domains.ad.proto.kerberos_client.getKerberosTGT") as mock_tgt:
        mock_tgt.side_effect = KerberosError(error=68)  # some other code, e.g. wrong realm
        with pytest.raises(KerberosRoastError):
            check_password("dc01", "valhalla.local", None, "ragnar", "x")


def _ctx(**params) -> ModuleContext:
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_password_spray_module_reports_valid_and_locked_accounts(tmp_path: Path):
    userfile = tmp_path / "users.txt"
    userfile.write_text("ragnar\nlagertha\nathelstan\n")
    ctx = _ctx(userfile=str(userfile), user_as_pass=False, delay=0)

    with patch("froot.domains.ad.modules.kerberos.password_spray.check_password") as mock_check:
        mock_check.side_effect = [
            SprayResult("ragnar", valid=True),
            SprayResult("lagertha", valid=False, locked_out=True, note="account locked out or disabled"),
            SprayResult("athelstan", valid=False, note="wrong password"),
        ]
        result = PasswordSprayModule().run(ctx)

    summaries = [f.summary for f in result.findings]
    assert any("VALID: ragnar:hunter2" in s for s in summaries)
    assert any("lagertha" in s and "locked" in s for s in summaries)
    assert any("1 valid, 1 locked/disabled" in s for s in summaries)
    assert mock_check.call_args_list[0][0][-1] == "hunter2"


def test_password_spray_module_user_as_pass_uses_each_username(tmp_path: Path):
    userfile = tmp_path / "users.txt"
    userfile.write_text("bjorn\nubbe\n")
    ctx = _ctx(userfile=str(userfile), user_as_pass=True, delay=0)

    with patch("froot.domains.ad.modules.kerberos.password_spray.check_password") as mock_check:
        mock_check.side_effect = [SprayResult("bjorn", valid=False, note="wrong password"),
                                   SprayResult("ubbe", valid=False, note="wrong password")]
        PasswordSprayModule().run(ctx)

    assert mock_check.call_args_list[0][0][-2:] == ("bjorn", "bjorn")
    assert mock_check.call_args_list[1][0][-2:] == ("ubbe", "ubbe")


def test_password_spray_module_requires_password_or_user_as_pass(tmp_path: Path):
    userfile = tmp_path / "users.txt"
    userfile.write_text("ragnar\n")
    auth = AuthContext(username="op", domain="valhalla.local", anonymous=True)
    ctx = ModuleContext(
        targets=["dc01.valhalla.local"], params={"userfile": str(userfile), "user_as_pass": False, "delay": 0},
        auth=auth, store=None, graph=None, audit=None, scope=None, engagement_id="E", operator="tester",
    )

    result = PasswordSprayModule().run(ctx)

    assert len(result.findings) == 1
    assert "required" in result.findings[0].summary


def test_password_spray_module_handles_missing_userfile():
    ctx = _ctx(userfile="/no/such/file.txt", user_as_pass=False, delay=0)
    result = PasswordSprayModule().run(ctx)
    assert "could not read" in result.findings[0].summary
