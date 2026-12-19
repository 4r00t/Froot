"""SMB protocol stack (DESIGN.md §3.2 enum.smb.shares, §3.5 lateral.exec.smb).

Built directly on Impacket's `SMBConnection` — the same primitive Impacket's
own `secretsdump.py` / `smbexec.py` / `wmiexec.py` use — so later modules
(cred.secretsdump, lateral.exec.smb) extend this client rather than
reimplementing SMB auth. Supports NTLM password auth, pass-the-hash, and
Kerberos.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.domains.ad.proto.auth import AuthContext

try:
    from impacket.smbconnection import SMBConnection
except ImportError:  # pragma: no cover - exercised only when impacket is absent
    SMBConnection = None


class SmbError(Exception):
    pass


@dataclass
class ShareInfo:
    name: str
    remark: str
    is_special: bool


class SmbClient:
    def __init__(self, target: str, auth: AuthContext) -> None:
        if SMBConnection is None:
            raise SmbError(
                "the 'impacket' package is required for SMB support — pip install impacket"
            )
        self.target = target
        self.auth = auth
        self._conn: Optional[SMBConnection] = None

    def connect(self) -> "SmbClient":
        # --dc-ip: see ldap_client.py's connect() for why this can't be
        # left as `self.target, self.target` — that silently ignored the flag.
        host = self.auth.dc_ip or self.target
        self._conn = SMBConnection(host, host, sess_port=445)

        if self.auth.use_kerberos:
            self._conn.kerberosLogin(
                self.auth.username,
                self.auth.password or "",
                self.auth.domain,
                lmhash="",
                nthash="",
                aesKey=self.auth.aes_key or "",
                kdcHost=self.auth.dc_ip,
            )
        elif self.auth.nt_hash:
            self._conn.login(
                self.auth.username,
                "",
                self.auth.domain,
                lmhash=self.auth.lm_hash,
                nthash=self.auth.nt_hash_only,
            )
        elif self.auth.anonymous:
            self._conn.login("", "")
        else:
            self._conn.login(self.auth.username, self.auth.password or "", self.auth.domain)

        return self

    def close(self) -> None:
        if self._conn:
            self._conn.close()

    # -- enumeration (DESIGN.md §3.2 enum.smb.shares) ----------------------
    def list_shares(self) -> list[ShareInfo]:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        shares = []
        for share in self._conn.listShares():
            name = share["shi1_netname"][:-1]  # NUL-terminated
            remark = share["shi1_remark"][:-1] if share["shi1_remark"] else ""
            share_type = share["shi1_type"]
            shares.append(ShareInfo(name=name, remark=remark, is_special=bool(share_type & 0x80000000)))
        return shares

    def list_dir(self, share: str, path: str = "*") -> list[str]:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        return [f.get_longname() for f in self._conn.listPath(share, path)]

    def whoami(self) -> str:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        return f"{self._conn.getServerName()}\\{self.auth.username}"

    # -- interactive shell operations (froot smb, evil-winrm-/smbclient-style) --
    def get_file(self, share: str, remote_path: str, local_path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        with open(local_path, "wb") as fh:
            self._conn.getFile(share, remote_path, fh.write)

    def put_file(self, share: str, local_path: str, remote_path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        with open(local_path, "rb") as fh:
            self._conn.putFile(share, remote_path, fh.read)

    def mkdir(self, share: str, path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        self._conn.createDirectory(share, path)

    def rmdir(self, share: str, path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        self._conn.deleteDirectory(share, path)

    def delete(self, share: str, path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        self._conn.deleteFile(share, path)

    def rename(self, share: str, old_path: str, new_path: str) -> None:
        if not self._conn:
            raise SmbError("not connected — call connect() first")
        self._conn.rename(share, old_path, new_path)
