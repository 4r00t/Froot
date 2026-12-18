"""Authentication resolution for the web domain — the web-app counterpart to
froot.domains.ad.proto.auth.AuthContext.

Deliberately a *separate* class, not a reuse of the AD AuthContext: an AD
identity is an NTLM/Kerberos principal, a web identity is a session cookie,
bearer token, API key, or HTTP basic credential. The two have nothing in
common except the shape the rest of the framework expects from "an auth
object" — register_with_store() and enough identity to label an audit
record. core.engine.Engine and core.module.ModuleContext never import this
class; they take whatever auth object the CLI layer hands them
(froot.core.engine.AuthLike is `Any` on purpose — see its docstring).

Fill this in as web modules need more auth material (e.g. CSRF tokens,
OAuth refresh flows) — nothing in core/ has to change for that.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.store.credentials import CredentialStore, CredKind, Credential


class WebAuthError(Exception):
    pass


@dataclass
class WebAuthContext:
    base_url: str
    username: Optional[str] = None
    password: Optional[str] = None
    session_cookie: Optional[str] = None       # raw "name=value" or Cookie header
    bearer_token: Optional[str] = None
    api_key: Optional[str] = None
    anonymous: bool = False
    verify_tls: bool = True
    proxy: Optional[str] = None

    @property
    def principal(self) -> str:
        return self.username or self.base_url

    def credential_kind(self) -> CredKind:
        if self.bearer_token:
            return CredKind.BEARER_TOKEN
        if self.session_cookie:
            return CredKind.SESSION_COOKIE
        if self.api_key:
            return CredKind.API_KEY
        return CredKind.PASSWORD

    def to_credential(self, source_module: str = "") -> Credential:
        secret = {
            CredKind.BEARER_TOKEN: self.bearer_token or "",
            CredKind.SESSION_COOKIE: self.session_cookie or "",
            CredKind.API_KEY: self.api_key or "",
            CredKind.PASSWORD: self.password or "",
        }[self.credential_kind()]
        return Credential(
            principal=self.principal,
            domain=self.base_url,
            kind=self.credential_kind(),
            secret=secret,
            source_module=source_module,
        )

    @classmethod
    def from_cli(
        cls,
        *,
        base_url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        session_cookie: Optional[str] = None,
        bearer_token: Optional[str] = None,
        api_key: Optional[str] = None,
        anonymous: bool = False,
        verify_tls: bool = True,
        proxy: Optional[str] = None,
    ) -> "WebAuthContext":
        if anonymous:
            return cls(
                base_url=base_url, anonymous=True,
                verify_tls=verify_tls, proxy=proxy,
            )
        if not any([password, session_cookie, bearer_token, api_key]):
            raise WebAuthError(
                "no credential material supplied: use --password, --cookie, --bearer-token, "
                "--api-key, or --anonymous"
            )
        return cls(
            base_url=base_url, username=username, password=password,
            session_cookie=session_cookie, bearer_token=bearer_token, api_key=api_key,
            verify_tls=verify_tls, proxy=proxy,
        )

    def register_with_store(self, store: CredentialStore, source_module: str = "") -> None:
        if self.anonymous:
            return
        store.add_credential(self.to_credential(source_module=source_module))
