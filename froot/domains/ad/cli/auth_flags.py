"""Shared authentication flags (DESIGN.md §5.3), attached to every module
command and to the `ldap`/`smb`/`acl` utility groups so auth is identical
everywhere on the CLI.

`-p/--password` always takes an explicit value when given — no optional-value
trick. An earlier version used click's `is_flag=False, flag_value=None`
pattern to let bare `-p` trigger a secure prompt, but that is fundamentally
ambiguous for a space-separated option: click (like every getopt-style
parser) cannot tell "the user meant -p to take no value" apart from "the
very next token — e.g. the target hostname — IS the value" whenever that
token doesn't start with '-'. Verified this concretely: `-p 10.0.0.1` (with
the target following a bare -p) silently consumed the target as the
password rather than prompting. The fix is a separate, unambiguous flag:
`--ask-pass`/`-A` never takes an argument, so it can never swallow anything.
"""
from __future__ import annotations

import click

from froot.domains.ad.proto.auth import AuthContext


def auth_options(fn):
    fn = click.option("-u", "--username", default="", help="authentication username")(fn)
    fn = click.option(
        "-p", "--password", default=None,
        # NB: default=None, not a custom Ellipsis-style sentinel — click
        # coerces an unrecognized default object (e.g. `...`) through its
        # inferred STRING type converter, which silently turns it into the
        # literal text "Ellipsis" instead of leaving it alone. Verified this
        # concretely: with `default=...`, omitting -p entirely produced
        # password == "Ellipsis" (a real string!) rather than a sentinel,
        # so "no credential supplied" was never raised. `None` is a type
        # click already understands and leaves untouched.
        help="NTLM password (always takes a value). Use -A/--ask-pass instead to be prompted securely.",
    )(fn)
    fn = click.option(
        "-A", "--ask-pass", "ask_pass", is_flag=True, default=False,
        help="prompt for the password securely instead of passing -p (never touches argv/history)",
    )(fn)
    fn = click.option("-H", "--hash", "nt_hash", default=None, help="pass-the-hash: [LM:]NT")(fn)
    fn = click.option("--aes", "aes_key", default=None, help="Kerberos AES key (pass-the-key)")(fn)
    fn = click.option("-d", "--domain", default="", help="target domain FQDN")(fn)
    fn = click.option("--dc-ip", default=None, help="target domain controller IP (skips DC location)")(fn)
    fn = click.option("-k", "--kerberos", is_flag=True, default=False, help="authenticate via Kerberos (ccache)")(fn)
    fn = click.option("--local-auth", is_flag=True, default=False, help="authenticate against local SAM, not the domain")(fn)
    fn = click.option("--no-pass", is_flag=True, default=False, help="anonymous / null session")(fn)
    return fn


def build_auth(
    *, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos, local_auth, no_pass
) -> AuthContext:
    return AuthContext.from_cli(
        username=username,
        password=password,
        ask_pass=ask_pass,
        nt_hash=nt_hash,
        aes_key=aes_key,
        domain=domain,
        dc_ip=dc_ip,
        kerberos=kerberos,
        local_auth=local_auth,
        no_pass=no_pass,
    )
