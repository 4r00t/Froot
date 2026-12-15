"""HTTP protocol stack for the web domain — the web counterpart to
froot.domains.ad.proto.ldap_client.LdapClient.

Same convention as the AD client: every web module should go through one
client class here rather than opening its own `requests`/`httpx` session,
so auth handling and (eventually) audit/rate-limit hooks stay in one place.
This is a thin starting skeleton for Yahya to build the real implementation
on top of (follow/strip redirects, TLS verification policy, proxying
through Burp/mitmproxy for manual triage, retry/backoff) — not a finished
client.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.domains.web.proto.auth import WebAuthContext

try:
    import requests
except ImportError:  # pragma: no cover - exercised only when requests is absent
    requests = None


class HttpError(Exception):
    pass


@dataclass
class HttpResponse:
    status_code: int
    headers: dict
    text: str
    url: str


class HttpClient:
    """Mirrors LdapClient's connect()/close() shape so the two domains read
    the same way in module code, even though the protocols share nothing."""

    def __init__(self, auth: WebAuthContext, *, verify_tls: bool = True, timeout: float = 10.0) -> None:
        self.auth = auth
        self.verify_tls = verify_tls
        self.timeout = timeout
        self._session: Optional["requests.Session"] = None

    def connect(self) -> "HttpClient":
        if requests is None:
            raise HttpError("the 'requests' package is required for web modules")
        self._session = requests.Session()
        if self.auth.session_cookie:
            name, _, value = self.auth.session_cookie.partition("=")
            self._session.cookies.set(name, value)
        if self.auth.bearer_token:
            self._session.headers["Authorization"] = f"Bearer {self.auth.bearer_token}"
        if self.auth.api_key:
            self._session.headers["X-API-Key"] = self.auth.api_key
        return self

    def request(self, method: str, path: str, **kwargs) -> HttpResponse:
        if self._session is None:
            raise HttpError("HttpClient.connect() must be called before request()")
        url = f"{self.auth.base_url.rstrip('/')}/{path.lstrip('/')}"
        resp = self._session.request(method, url, timeout=self.timeout, verify=self.verify_tls, **kwargs)
        return HttpResponse(status_code=resp.status_code, headers=dict(resp.headers), text=resp.text, url=resp.url)

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None
