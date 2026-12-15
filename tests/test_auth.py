import pytest

from froot.domains.ad.proto.auth import AuthContext, AuthError


def test_password_value_given_directly():
    auth = AuthContext.from_cli(username="alice", domain="lab.local", password="hunter2")
    assert auth.password == "hunter2"


def test_password_not_given_and_no_ask_pass_raises():
    with pytest.raises(AuthError):
        AuthContext.from_cli(username="alice", domain="lab.local")


def test_click_option_default_round_trips_as_none_not_a_stringified_sentinel():
    """Regression test for a bug introduced while fixing the -p/-A split:
    click coerces an unrecognized default object (e.g. a custom Ellipsis
    sentinel) through its inferred STRING type converter, silently turning
    "not given at all" into the literal string "Ellipsis" rather than a
    sentinel — which made `-p` optional-but-missing produce a *real*
    password of "Ellipsis" instead of raising "no credential supplied".
    This exercises the actual click option, not just AuthContext.from_cli's
    own defaults, so it would have caught that regression."""
    import click
    from click.testing import CliRunner

    from froot.domains.ad.cli.auth_flags import auth_options

    @click.command()
    @auth_options
    def cmd(**kwargs):
        click.echo(repr(kwargs["password"]))

    result = CliRunner().invoke(cmd, ["-u", "alice", "-A"])
    assert result.output.strip() == "None"


def test_password_and_ask_pass_together_is_rejected():
    with pytest.raises(AuthError):
        AuthContext.from_cli(username="alice", domain="lab.local", password="x", ask_pass=True)


def test_ask_pass_prompts_via_getpass(monkeypatch):
    monkeypatch.setattr("froot.domains.ad.proto.auth.getpass.getpass", lambda prompt="": "prompted-secret")
    auth = AuthContext.from_cli(username="alice", domain="lab.local", ask_pass=True)
    assert auth.password == "prompted-secret"


def test_no_pass_gives_anonymous_context():
    auth = AuthContext.from_cli(username="", domain="lab.local", no_pass=True)
    assert auth.anonymous is True


def test_hash_alone_is_sufficient_credential():
    auth = AuthContext.from_cli(username="alice", domain="lab.local", nt_hash="a" * 32)
    assert auth.nt_hash == "a" * 32


# -- lm_hash placeholder bug (DESIGN.md §5.3: "-H :<NT>" must be valid) -----

def test_lm_hash_no_colon_uses_blank_placeholder():
    auth = AuthContext(username="u", domain="d", nt_hash="a" * 32)
    assert auth.lm_hash == "aad3b435b51404eeaad3b435b51404ee"
    assert len(auth.lm_hash) == 32


def test_lm_hash_explicit_empty_lm_also_uses_placeholder():
    # ":<NT>" syntax: LM half explicitly empty. Must NOT be "" — ldap3's
    # NTLMv2 pass-the-hash detection (ntowf_v2) only recognizes hash mode
    # when BOTH halves are exactly 32 hex chars.
    auth = AuthContext(username="u", domain="d", nt_hash=":" + "b" * 32)
    assert auth.lm_hash == "aad3b435b51404eeaad3b435b51404ee"


def test_lm_hash_explicit_lm_value_is_preserved():
    auth = AuthContext(username="u", domain="d", nt_hash=("c" * 32) + ":" + ("d" * 32))
    assert auth.lm_hash == "c" * 32
    assert auth.nt_hash_only == "d" * 32


def test_ldap_pass_the_hash_password_string_is_recognized_as_hash_mode():
    """Reproduces the exact check ldap3's ntowf_v2() uses to decide between
    pass-the-hash and plaintext-password mode, for both supported -H syntaxes."""
    for nt_hash in (":" + "e" * 32, "f" * 32):
        auth = AuthContext(username="u", domain="d", nt_hash=nt_hash)
        password = f"{auth.lm_hash}:{auth.nt_hash_only}"
        parts = password.split(":")
        assert len(parts) == 2 and len(parts[0]) == 32 and len(parts[1]) == 32
