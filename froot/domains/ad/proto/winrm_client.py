"""WinRM protocol stack (DESIGN.md §3.5 lateral.exec.winrm) — the evil-winrm
equivalent. Built on `pywinrm`, the standard Python WinRM (WS-Man/SOAP)
client, the same way smb_client.py sits on impacket's SMBConnection: a thin
wrapper so the interactive shell (froot/domains/ad/cli/shells.py) doesn't
touch pywinrm directly.

Known gap: pass-the-hash. impacket's SMB/LDAP clients take an NT hash
natively; pywinrm's NTLM transport (`requests_ntlm`, itself on top of
`pyspnego` or `ntlm-auth` depending on version) only ever derives its key
from a cleartext password, with no supported hash-injection hook.
Reproducing evil-winrm's `-H` here would mean monkeypatching whichever of
those internals the installed version uses — undocumented and
version-fragile — with no WinRM-capable host reachable from this dev box to
verify it against. So `connect()` refuses -H outright instead of shipping
something that might silently fail or, worse, silently authenticate wrong.
Use -p/--password or -k/--kerberos until this has a real target to test on.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.domains.ad.proto.auth import AuthContext

try:
    import winrm
except ImportError:  # pragma: no cover - exercised only when pywinrm is absent
    winrm = None


class WinrmError(Exception):
    pass


@dataclass
class WinrmResult:
    status_code: int
    std_out: str
    std_err: str


class WinrmClient:
    def __init__(self, target: str, auth: AuthContext, *, port: Optional[int] = None, use_ssl: bool = False) -> None:
        if winrm is None:
            raise WinrmError("the 'pywinrm' package is required for WinRM support — pip install pywinrm")
        if auth.nt_hash:
            raise WinrmError(
                "pass-the-hash over WinRM isn't implemented yet (see winrm_client.py docstring) "
                "— use -p/--password or -k/--kerberos for now"
            )
        self.target = target
        self.auth = auth
        self.port = port or (5986 if use_ssl else 5985)
        self.use_ssl = use_ssl
        self._session = None

    def connect(self) -> "WinrmClient":
        scheme = "https" if self.use_ssl else "http"
        endpoint = f"{scheme}://{self.target}:{self.port}/wsman"

        if self.auth.use_kerberos:
            transport = "kerberos"
            username = self.auth.principal
        else:
            transport = "ntlm"
            username = f"{self.auth.domain}\\{self.auth.username}" if self.auth.domain else self.auth.username

        self._session = winrm.Session(
            endpoint, auth=(username, self.auth.password or ""), transport=transport,
            server_cert_validation="ignore" if self.use_ssl else "validate",
        )
        # pywinrm's Session is lazy (no socket/auth happens until the first
        # real request) — probe now so bad creds/unreachable hosts fail here,
        # in connect(), rather than on the shell's first typed command.
        self.run_ps("$PSVersionTable.PSVersion.Major")
        return self

    def run_cmd(self, command: str, args: Optional[list[str]] = None) -> WinrmResult:
        if not self._session:
            raise WinrmError("not connected — call connect() first")
        try:
            result = self._session.run_cmd(command, args or [])
        except Exception as exc:  # pywinrm raises its own transport/auth errors
            raise WinrmError(str(exc)) from exc
        return WinrmResult(
            status_code=result.status_code,
            std_out=result.std_out.decode(errors="replace"),
            std_err=result.std_err.decode(errors="replace"),
        )

    def run_ps(self, script: str) -> WinrmResult:
        if not self._session:
            raise WinrmError("not connected — call connect() first")
        try:
            result = self._session.run_ps(script)
        except Exception as exc:
            raise WinrmError(str(exc)) from exc
        return WinrmResult(
            status_code=result.status_code,
            std_out=result.std_out.decode(errors="replace"),
            std_err=result.std_err.decode(errors="replace"),
        )

    def close(self) -> None:
        # pywinrm's Session has no persistent connection to tear down —
        # each run_cmd/run_ps opens and closes its own remote shell.
        self._session = None
