"""MSSQL (TDS) protocol stack backing `froot client mssql` — a thin wrapper
around Impacket's own `tds.MSSQL` connect/login, so auth flows through our
shared AuthContext like every other client here instead of reimplementing
the TDS login handshake Impacket already has right. The shell itself hands
off straight to Impacket's own `examples.mssqlshell.SQLSHELL` (see
cli/shells.py) rather than reimplementing its large command set
(enum_logins, xp_cmdshell, use_link, impersonation, upload/download, ...).
"""
from __future__ import annotations

from typing import Optional

from froot.domains.ad.proto.auth import AuthContext

try:
    from impacket.tds import MSSQL
except ImportError:  # pragma: no cover - exercised only when impacket is absent
    MSSQL = None


class MssqlError(Exception):
    pass


class MssqlClient:
    def __init__(self, target: str, auth: AuthContext, port: int = 1433, database: Optional[str] = None) -> None:
        if MSSQL is None:
            raise MssqlError(
                "the 'impacket' package is required for MSSQL support — pip install impacket"
            )
        self.target = target
        self.auth = auth
        self.port = port
        self.database = database
        self.conn: Optional[MSSQL] = None

    def connect(self, windows_auth: bool = False) -> "MssqlClient":
        host = self.auth.dc_ip or self.target
        self.conn = MSSQL(host, port=self.port, remoteName=self.target)
        self.conn.connect()

        # MSSQL.login()/kerberosLogin() want "LMHASH:NTHASH" (both halves,
        # colon-separated) or None — never a bare NT hash — so build it from
        # the same lm_hash/nt_hash_only properties smb_client.py uses rather
        # than passing auth.nt_hash straight through.
        hashes = f"{self.auth.lm_hash}:{self.auth.nt_hash_only}" if self.auth.nt_hash else None

        try:
            if self.auth.use_kerberos:
                ok = self.conn.kerberosLogin(
                    self.database, self.auth.username, self.auth.password or "", self.auth.domain,
                    hashes=hashes, aesKey=self.auth.aes_key or "", kdcHost=self.auth.dc_ip,
                )
            else:
                ok = self.conn.login(
                    self.database, self.auth.username, self.auth.password or "", self.auth.domain,
                    hashes=hashes, useWindowsAuth=windows_auth,
                )
        except Exception as exc:
            raise MssqlError(f"login failed: {exc}") from exc

        if not ok:
            raise MssqlError(f"login failed for {self.auth.principal}@{self.target}")
        return self

    def close(self) -> None:
        if self.conn:
            self.conn.disconnect()
