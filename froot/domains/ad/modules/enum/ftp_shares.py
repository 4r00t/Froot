"""enum.ftp.shares — enumerate FTP access and list a directory, the FTP
analogue of enum.smb.shares. Most useful for the anonymous-login check
(no creds needed — pass --no-pass) that routinely turns up alongside open
SMB shares on the same host.

Mirrors: ftp -i / NetExec --ftp / nmap ftp-anon.
"""
from __future__ import annotations

from froot.core.module import Finding, Module, ModuleContext, ModuleResult, Phase
from froot.core.registry import default_registry
from froot.domains.ad.proto.ftp_client import FtpClient


class FtpSharesModule(Module):
    id = "enum.ftp.shares"
    phase = Phase.ENUM
    attack_ids = ("T1135",)
    summary = "Enumerate FTP access (anonymous login) and list a directory"
    mirrors = "ftp -i / NetExec --ftp / nmap ftp-anon"
    options = (
        (("--path",), {"default": "/", "help": "directory to list (default: /)"}),
    )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        target = ctx.require_target()
        path = ctx.params.get("path") or "/"
        client = FtpClient(target, ctx.auth).connect()
        try:
            welcome = client.welcome()
            entries = client.list_dir(path)
        finally:
            client.close()

        findings = [Finding(summary=f"ftp: banner: {welcome}")]
        if ctx.auth.anonymous or not ctx.auth.username:
            findings.append(Finding(summary="ftp: anonymous login succeeded"))
        if entries:
            findings.extend(
                Finding(summary=f"ftp: {'[dir] ' if e.is_dir else ''}{e.name}") for e in entries
            )
        else:
            findings.append(Finding(summary=f"ftp: '{path}' is empty"))

        return ModuleResult(findings=findings, raw=entries)


default_registry.register(FtpSharesModule())
