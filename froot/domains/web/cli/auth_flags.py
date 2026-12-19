"""Web-domain CLI auth flags — the web counterpart to
froot.domains.ad.cli.auth_flags, attached to web module commands once Yahya
adds any. Kept as a fully separate flag set (not shared with AD's
`auth_options`/`build_auth`) because a web identity has nothing in common
with an NTLM/Kerberos one: no -u/-p/-H/--aes/-k/--dc-ip here, just the
things a web session actually needs.
"""
from __future__ import annotations

import click

from froot.domains.web.proto.auth import WebAuthContext


def web_auth_options(fn):
    fn = click.option("--username", default=None, help="HTTP basic auth username")(fn)
    fn = click.option("--password", default=None, help="HTTP basic auth password")(fn)
    fn = click.option("--cookie", "session_cookie", default=None, help="session cookie, 'name=value'")(fn)
    fn = click.option("--bearer-token", default=None, help="Authorization: Bearer <token>")(fn)
    fn = click.option("--api-key", default=None, help="API key sent as X-API-Key")(fn)
    fn = click.option("--anonymous", is_flag=True, default=False, help="no credential material — unauthenticated")(fn)
    fn = click.option("--insecure", is_flag=True, default=False, help="skip TLS certificate verification")(fn)
    fn = click.option("--proxy", default=None, help="upstream HTTP(S) proxy URL, e.g. http://127.0.0.1:8080")(fn)
    return fn


def build_web_auth(
    *, base_url, username, password, session_cookie, bearer_token, api_key, anonymous,
    insecure=False, proxy=None,
) -> WebAuthContext:
    return WebAuthContext.from_cli(
        base_url=base_url, username=username, password=password,
        session_cookie=session_cookie, bearer_token=bearer_token, api_key=api_key, anonymous=anonymous,
        verify_tls=not insecure, proxy=proxy,
    )
