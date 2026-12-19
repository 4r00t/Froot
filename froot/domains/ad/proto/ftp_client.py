"""FTP protocol stack, backing `enum.ftp.shares` and the `froot ftp`
interactive shell — the FTP analogue of smb_client.py, for both the
anonymous-login / exposed-root-dir checks and real file-transfer/navigation
operations pentesters routinely run against FTP alongside SMB.
"""
from __future__ import annotations

from dataclasses import dataclass
from ftplib import FTP, error_perm, error_temp
from typing import Optional

from froot.domains.ad.proto.auth import AuthContext


class FtpError(Exception):
    pass


@dataclass
class FtpEntry:
    name: str
    is_dir: bool


class FtpClient:
    def __init__(self, target: str, auth: AuthContext, *, port: int = 21, timeout: float = 10.0) -> None:
        self.target = target
        self.auth = auth
        self.port = port
        self.timeout = timeout
        self._ftp: Optional[FTP] = None

    def connect(self) -> "FtpClient":
        self._ftp = FTP()
        try:
            self._ftp.connect(self.target, self.port, timeout=self.timeout)
            if self.auth.anonymous or not self.auth.username:
                self._ftp.login()  # anonymous
            else:
                self._ftp.login(self.auth.username, self.auth.password or "")
        except (error_perm, error_temp, OSError) as exc:
            raise FtpError(str(exc)) from exc
        return self

    def welcome(self) -> str:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        return self._ftp.getwelcome()

    def list_dir(self, path: str = "/") -> list[FtpEntry]:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        entries: list[FtpEntry] = []
        try:
            for name, facts in self._ftp.mlsd(path):
                if name in (".", ".."):
                    continue
                entries.append(FtpEntry(name=name, is_dir=facts.get("type") == "dir"))
        except error_perm:
            # MLSD (RFC 3659) isn't implemented by every FTP daemon — fall
            # back to a bare name listing with no directory/file distinction.
            for raw_name in self._ftp.nlst(path):
                entries.append(FtpEntry(name=raw_name.rsplit("/", 1)[-1], is_dir=False))
        return entries

    def close(self) -> None:
        if self._ftp:
            try:
                self._ftp.quit()
            except Exception:
                self._ftp.close()

    # -- interactive shell operations (froot ftp) --------------------------
    def pwd(self) -> str:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        return self._ftp.pwd()

    def cwd(self, path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        try:
            self._ftp.cwd(path)
        except error_perm as exc:
            raise FtpError(str(exc)) from exc

    def get_file(self, remote_path: str, local_path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        with open(local_path, "wb") as fh:
            self._ftp.retrbinary(f"RETR {remote_path}", fh.write)

    def put_file(self, local_path: str, remote_path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        with open(local_path, "rb") as fh:
            self._ftp.storbinary(f"STOR {remote_path}", fh)

    def mkdir(self, path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        self._ftp.mkd(path)

    def rmdir(self, path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        self._ftp.rmd(path)

    def delete(self, path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        self._ftp.delete(path)

    def rename(self, old_path: str, new_path: str) -> None:
        if not self._ftp:
            raise FtpError("not connected — call connect() first")
        self._ftp.rename(old_path, new_path)
