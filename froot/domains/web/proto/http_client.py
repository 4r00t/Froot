"""HTTP protocol stack for the web domain — the web counterpart to
froot.domains.ad.proto.ldap_client.LdapClient.

Same convention as the AD client: every web module should go through one
client class here rather than opening its own `requests`/`httpx` session,
so auth handling and audit/rate-limit hooks stay in one place. Transport
policy (redirects, TLS verification, proxying, retry/backoff) is
configurable both on the client and per request.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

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

    def __init__(
        self,
        auth: WebAuthContext,
        *,
        verify_tls: Optional[bool] = None,
        timeout: float = 10.0,
        follow_redirects: bool = True,
        proxy: Optional[str] = None,
        max_retries: int = 2,
        backoff_factor: float = 0.5,
        sleep=time.sleep,
    ) -> None:
        self.auth = auth
        self.verify_tls = auth.verify_tls if verify_tls is None else verify_tls
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.proxy = auth.proxy if proxy is None else proxy
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.sleep = sleep
        self._session: Optional["requests.Session"] = None

    def _apply_cookies(self, cookie_header: str) -> None:
        for raw_pair in cookie_header.split(";"):
            pair = raw_pair.strip()
            if not pair or "=" not in pair:
                continue
            name, value = pair.split("=", 1)
            name = name.strip()
            if name:
                self._session.cookies.set(name, value.strip())

    def _build_url(self, path: str) -> str:
        if not path:
            return self.auth.base_url
        if path.startswith(("http://", "https://")):
            return path
        parts = urlsplit(self.auth.base_url)
        base_path = parts.path.rstrip("/")
        joined_path = f"{base_path}/{path.lstrip('/')}"
        if parts.query and "?" not in joined_path:
            joined_path = f"{joined_path}?{parts.query}"
        if parts.fragment and "#" not in joined_path:
            joined_path = f"{joined_path}#{parts.fragment}"
        return urlunsplit((parts.scheme, parts.netloc, joined_path, "", ""))

    def connect(self) -> "HttpClient":
        if requests is None:
            raise HttpError("the 'requests' package is required for web modules")
        self._session = requests.Session()
        self._session.verify = self.verify_tls
        if self.proxy:
            self._session.proxies = {"http": self.proxy, "https": self.proxy}
        if self.auth.session_cookie:
            self._apply_cookies(self.auth.session_cookie)
        if self.auth.bearer_token:
            self._session.headers["Authorization"] = f"Bearer {self.auth.bearer_token}"
        if self.auth.api_key:
            self._session.headers["X-API-Key"] = self.auth.api_key
        if self.auth.username and self.auth.password:
            self._session.auth = (self.auth.username, self.auth.password)
        return self

    def request(self, method: str, path: str, **kwargs) -> HttpResponse:
        if self._session is None:
            raise HttpError("HttpClient.connect() must be called before request()")
        url = self._build_url(path)

        if "follow_redirects" in kwargs:
            follow_redirects = kwargs.pop("follow_redirects")
            kwargs.pop("allow_redirects", None)
        else:
            follow_redirects = kwargs.pop("allow_redirects", self.follow_redirects)
        timeout = kwargs.pop("timeout", self.timeout)
        verify = kwargs.pop("verify", self.verify_tls)
        proxies = kwargs.pop("proxies", None)

        request_kwargs = dict(kwargs)
        request_kwargs.update(
            timeout=timeout,
            verify=verify,
            allow_redirects=follow_redirects,
        )
        if proxies is not None:
            request_kwargs["proxies"] = proxies

        retryable = (requests.exceptions.ConnectionError, requests.exceptions.Timeout)
        idempotent = method.upper() in {"GET", "HEAD", "OPTIONS"}
        max_attempts = self.max_retries + 1 if idempotent else 1
        last_exc: Optional[Exception] = None
        for attempt in range(max_attempts):
            try:
                resp = self._session.request(method, url, **request_kwargs)
                return HttpResponse(
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    text=resp.text,
                    url=resp.url,
                )
            except retryable as exc:
                last_exc = exc
                if attempt >= max_attempts - 1:
                    break
                self.sleep(self.backoff_factor * (2 ** attempt))
        raise HttpError(
            f"{method} {url} failed after {max_attempts} attempts: {last_exc}"
        ) from last_exc

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None
