"""proto/ticketer.py's Ticketer (real crypto, no mocking — forging is
pure local computation, so building a real golden/silver ticket and
reading it back with Impacket's own CCache is a stronger test than
mocking would be) and kerberos.ticketer (mocking Ticketer/save_ticket,
same approach as the other kerberos module tests)."""
from unittest.mock import MagicMock, patch

import pytest
from impacket.krb5.ccache import CCache

from froot.core.module import ModuleContext
from froot.domains.ad.modules.kerberos.ticketer import TicketerModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ticketer import ForgedTicket, Ticketer, TicketerError, save_ticket

DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"


def test_ticketer_requires_a_forging_key():
    with pytest.raises(TicketerError, match="--key-nthash or --key-aes"):
        Ticketer(target="baduser", domain="valhalla.local", domain_sid=DOMAIN_SID)


def test_forge_golden_ticket_with_nthash_round_trips_through_ccache(tmp_path):
    ticketer = Ticketer(target="baduser", domain="valhalla.local", domain_sid=DOMAIN_SID, key_nthash="a" * 32)

    forged = ticketer.forge()

    assert forged.is_tgt is True
    out = tmp_path / "baduser.ccache"
    save_ticket(forged, str(out))

    ccache = CCache.loadFile(str(out))
    assert ccache.credentials[0].header["client"].prettyPrint() == b"baduser@VALHALLA.LOCAL"
    assert ccache.credentials[0].header["server"].prettyPrint() == b"krbtgt/VALHALLA.LOCAL@VALHALLA.LOCAL"


def test_forge_silver_ticket_with_aes_targets_the_given_spn(tmp_path):
    ticketer = Ticketer(
        target="baduser", domain="valhalla.local", domain_sid=DOMAIN_SID,
        key_aes="a" * 64, spn="cifs/dc01.valhalla.local",
    )

    forged = ticketer.forge()

    assert forged.is_tgt is False
    out = tmp_path / "baduser.ccache"
    save_ticket(forged, str(out))

    ccache = CCache.loadFile(str(out))
    assert ccache.credentials[0].header["server"].prettyPrint() == b"cifs/dc01.valhalla.local@VALHALLA.LOCAL"


def test_forge_honors_extra_sid_and_user_id(tmp_path):
    from impacket.krb5.pac import PAC_LOGON_INFO, VALIDATION_INFO

    ticketer = Ticketer(
        target="baduser", domain="valhalla.local", domain_sid=DOMAIN_SID, key_nthash="a" * 32,
        extra_sid="S-1-5-21-9-9-9-519", user_id="1337",
    )
    kdc_rep, pac_infos = ticketer._create_basic_ticket(None, None)
    _enc_rep, _enc_ticket, pac_infos = ticketer._customize_ticket(kdc_rep, pac_infos)

    validation_info = VALIDATION_INFO()
    validation_info.fromString(pac_infos[PAC_LOGON_INFO])
    validation_info.fromStringReferents(pac_infos[PAC_LOGON_INFO], len(validation_info.getData()))
    assert validation_info["Data"]["UserId"] == 1337
    assert validation_info["Data"]["SidCount"] == 1


def test_save_ticket_uses_fromtgs_for_a_silver_ticket(tmp_path):
    forged = ForgedTicket(data=b"x", session_key=MagicMock(), is_tgt=False)
    with patch("froot.domains.ad.proto.ticketer.CCache") as mock_cls:
        instance = mock_cls.return_value
        save_ticket(forged, str(tmp_path / "out.ccache"))

    instance.fromTGS.assert_called_once()
    instance.fromTGT.assert_not_called()


def _auth(**kwargs) -> AuthContext:
    return AuthContext(username="op", domain="valhalla.local", anonymous=True, **kwargs)


def _ctx(**params) -> ModuleContext:
    defaults = dict(
        as_user="baduser", domain_sid=DOMAIN_SID, key_nthash="a" * 32, key_aes=None, spn=None,
        groups="513,512,520,518,519", extra_sid=None, user_id="500", old_pac=False, duration=87600,
        request=False, out=None,
    )
    defaults.update(params)
    return ModuleContext(
        targets=["dc01.valhalla.local"], params=defaults, auth=_auth(), store=None, graph=None,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_ticketer_module_forges_golden_by_default():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls, \
         patch("froot.domains.ad.modules.kerberos.ticketer.save_ticket") as mock_save:
        instance = mock_cls.return_value
        instance.forge.return_value = ForgedTicket(data=b"x", session_key=MagicMock(), is_tgt=True)

        result = TicketerModule().run(ctx)

    instance.forge.assert_called_once_with(request_auth=None, dc_ip="dc01.valhalla.local")
    mock_save.assert_called_once()
    assert "golden ticket" in result.findings[0].summary
    assert "baduser.ccache" in result.findings[0].summary


def test_ticketer_module_forges_silver_when_spn_given():
    ctx = _ctx(spn="cifs/dc01.valhalla.local")
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls, \
         patch("froot.domains.ad.modules.kerberos.ticketer.save_ticket"):
        instance = mock_cls.return_value
        instance.forge.return_value = ForgedTicket(data=b"x", session_key=MagicMock(), is_tgt=False)

        result = TicketerModule().run(ctx)

    assert "silver ticket" in result.findings[0].summary


def test_ticketer_module_passes_real_auth_through_when_request_is_set():
    ctx = _ctx(request=True)
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls, \
         patch("froot.domains.ad.modules.kerberos.ticketer.save_ticket"):
        instance = mock_cls.return_value
        instance.forge.return_value = ForgedTicket(data=b"x", session_key=MagicMock(), is_tgt=True)

        result = TicketerModule().run(ctx)

    instance.forge.assert_called_once_with(request_auth=ctx.auth, dc_ip="dc01.valhalla.local")
    assert "diamond ticket" in result.findings[0].summary


def test_ticketer_module_reports_build_failure_without_raising():
    ctx = _ctx(key_nthash=None, key_aes=None)
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls:
        mock_cls.side_effect = TicketerError("--key-nthash or --key-aes is required")

        result = TicketerModule().run(ctx)

    assert "ticketer failed" in result.findings[0].summary


def test_ticketer_module_reports_forge_failure_without_raising():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls:
        mock_cls.return_value.forge.side_effect = TicketerError("the template ticket uses rc4_hmac")

        result = TicketerModule().run(ctx)

    assert "ticketer failed" in result.findings[0].summary


def test_ticketer_module_dry_run_does_not_forge():
    ctx = _ctx()
    with patch("froot.domains.ad.modules.kerberos.ticketer.Ticketer") as mock_cls:
        result = TicketerModule().dry_run(ctx)

    mock_cls.return_value.forge.assert_not_called()
    assert "would forge a golden ticket" in result.findings[0].summary
