"""lateral.smbexec/psexec/wmiexec/dcomexec — mocking each proto client the
same way test_rpc_modules.py mocks RpcClient: the modules just translate
ModuleContext into a connect()/exec()/close() call sequence, so protocol
correctness lives in (and is tested by) the proto/*_client.py files, not
here."""
from unittest.mock import patch

from froot.core.module import ModuleContext
from froot.domains.ad.modules.lateral.dcomexec import DcomexecModule
from froot.domains.ad.modules.lateral.psexec import PsexecModule
from froot.domains.ad.modules.lateral.smbexec import SmbexecModule
from froot.domains.ad.modules.lateral.wmiexec import WmiexecModule
from froot.domains.ad.proto.auth import AuthContext


def _auth() -> AuthContext:
    return AuthContext(username="operator", domain="valhalla.local", password="x")


def _ctx(**params) -> ModuleContext:
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=params, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_smbexec_module_runs_command_and_reports_output():
    ctx = _ctx(command="whoami", share="C$", shell_type="cmd", service_name=None)
    with patch("froot.domains.ad.modules.lateral.smbexec.SmbexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.exec.return_value = type("R", (), {"output": "nt authority\\system\r\n", "service_name": "abcd1234"})()

        result = SmbexecModule().run(ctx)

    mock_cls.assert_called_once_with(ctx.targets[0], ctx.auth, share="C$", service_name=None)
    instance.exec.assert_called_once_with("whoami", shell_type="cmd")
    instance.close.assert_called_once()
    assert "nt authority" in result.findings[0].summary
    assert result.findings[0].severity == "critical"


def test_smbexec_module_reports_error_without_raising():
    from froot.domains.ad.proto.smbexec_client import SmbexecError

    ctx = _ctx(command="whoami", share="C$", shell_type="cmd", service_name=None)
    with patch("froot.domains.ad.modules.lateral.smbexec.SmbexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.connect.side_effect = SmbexecError("SCMR bind failed")

        result = SmbexecModule().run(ctx)

    assert "smbexec failed" in result.findings[0].summary
    instance.close.assert_called_once()


def test_smbexec_module_dry_run_does_not_connect():
    ctx = _ctx(command="whoami", share="C$", shell_type="cmd", service_name=None)
    with patch("froot.domains.ad.modules.lateral.smbexec.SmbexecClient") as mock_cls:
        result = SmbexecModule().dry_run(ctx)

    mock_cls.assert_not_called()
    assert "would create a temporary service" in result.findings[0].summary


def test_psexec_module_runs_command_and_reports_codes():
    ctx = _ctx(command="whoami", service_name=None)
    with patch("froot.domains.ad.modules.lateral.psexec.PsexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.exec.return_value = type(
            "R", (), {"output": "nt authority\\system\r\n", "error_code": 0, "return_code": 0}
        )()

        result = PsexecModule().run(ctx)

    instance.exec.assert_called_once_with("whoami")
    instance.close.assert_called_once()
    assert "as SYSTEM" in result.findings[0].summary
    assert result.findings[0].data["return_code"] == 0


def test_wmiexec_module_runs_command_with_shell_type_and_share():
    ctx = _ctx(command="whoami", share="ADMIN$", shell_type="powershell")
    with patch("froot.domains.ad.modules.lateral.wmiexec.WmiexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.exec.return_value = type("R", (), {"output": "winner"})()

        result = WmiexecModule().run(ctx)

    mock_cls.assert_called_once_with(ctx.targets[0], ctx.auth, share="ADMIN$")
    instance.exec.assert_called_once_with("whoami", shell_type="powershell")
    assert "winner" in result.findings[0].summary


def test_dcomexec_module_passes_object_choice_through():
    ctx = _ctx(command="whoami", share="ADMIN$", shell_type="cmd", object="shellwindows")
    with patch("froot.domains.ad.modules.lateral.dcomexec.DcomexecClient") as mock_cls:
        instance = mock_cls.return_value
        instance.connect.return_value = instance
        instance.exec.return_value = type("R", (), {"output": "winner"})()

        result = DcomexecModule().run(ctx)

    mock_cls.assert_called_once_with(ctx.targets[0], ctx.auth, share="ADMIN$", dcom_object="shellwindows")
    assert "shellwindows" in result.findings[0].summary
