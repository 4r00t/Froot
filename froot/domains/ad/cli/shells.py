"""Interactive remote shells: `froot smb` (smbclient-style), `froot winrm`
(evil-winrm-style), and `froot ftp` (plain ftp(1)-style). Unlike the rest of
the AD CLI, these aren't Modules — there's no single `run()`/finding to
produce, just a REPL that keeps issuing operator-typed actions against one
open connection — so they live here as plain click commands, wired into
`cli/commands.py::register()` the same way the `ldap`/`adcs` utility groups
are.
"""
from __future__ import annotations

import ntpath
import os

import click

from froot.cli.common import CliState, require_scope
from froot.core.module import Impact
from froot.domains.ad.cli.auth_flags import auth_options, build_auth
from froot.domains.ad.proto.auth import AuthError
from froot.domains.ad.proto.ftp_client import FtpClient, FtpError
from froot.domains.ad.proto.smb_client import SmbClient, SmbError
from froot.domains.ad.proto.winrm_client import WinrmClient, WinrmError

SMB_HELP = (
    "ls [path] | cd <dir> | pwd | lcd <dir> | get <remote> [local] | put <local> [remote] | "
    "mkdir <dir> | rmdir <dir> | rm <file> | rename <old> <new> | use <share> | shares | "
    "help | exit"
)


def _audit(state: CliState, module_id: str, attack_ids: tuple, target: str, params: dict, result: str) -> None:
    state.audit.record(
        operator=state.operator, engagement_id=state.engagement.engagement_id, module_id=module_id,
        attack_ids=attack_ids, target=target, params=params, scope_verdict="allowed",
        impact=Impact.STATE_CHANGING.value, result=result, correlation_id=module_id,
    )


def _run_smb_shell(state: CliState, client: SmbClient, target: str, share: str) -> None:
    cwd = "\\"
    click.secho(f"[*] smbclient-style shell on \\\\{target}\\{share} — type 'help' for commands, 'exit' to quit.", fg="green")

    while True:
        try:
            line = click.prompt(f"smb {share}:{cwd}>", prompt_suffix=" ")
        except (EOFError, click.exceptions.Abort):
            break
        line = line.strip()
        if not line:
            continue
        cmd, *args = line.split()
        cmd = cmd.lower()

        try:
            if cmd in ("exit", "quit"):
                break
            elif cmd == "help":
                click.echo(SMB_HELP)
            elif cmd == "shares":
                for s in client.list_shares():
                    click.echo(f"    {s.name}" + (f"  ({s.remark})" if s.remark else ""))
            elif cmd == "use":
                if not args:
                    raise SmbError("usage: use <share>")
                share, cwd = args[0], "\\"
            elif cmd == "pwd":
                click.echo(f"\\\\{target}\\{share}{cwd}")
            elif cmd == "lcd":
                if not args:
                    raise SmbError("usage: lcd <local-dir>")
                os.chdir(args[0])
                click.echo(os.getcwd())
            elif cmd == "ls":
                listing_dir = ntpath.normpath(ntpath.join(cwd, args[0])) if args else cwd
                for name in client.list_dir(share, ntpath.join(listing_dir, "*")):
                    if name not in (".", ".."):
                        click.echo(f"    {name}")
            elif cmd == "cd":
                if not args:
                    raise SmbError("usage: cd <dir>")
                cwd = ntpath.normpath(ntpath.join(cwd, args[0]))
            elif cmd == "get":
                if not args:
                    raise SmbError("usage: get <remote> [local]")
                remote = ntpath.join(cwd, args[0])
                local = args[1] if len(args) > 1 else os.path.basename(args[0])
                client.get_file(share, remote, local)
                click.echo(f"[+] downloaded {remote} -> {local}")
                _audit(state, "smb.shell.get", ("T1039",), target, {"share": share, "remote": remote}, "ok")
            elif cmd == "put":
                if not args:
                    raise SmbError("usage: put <local> [remote]")
                local = args[0]
                remote = ntpath.join(cwd, args[1] if len(args) > 1 else os.path.basename(local))
                client.put_file(share, local, remote)
                click.echo(f"[+] uploaded {local} -> {remote}")
                _audit(state, "smb.shell.put", ("T1105",), target, {"share": share, "remote": remote}, "ok")
            elif cmd == "mkdir":
                if not args:
                    raise SmbError("usage: mkdir <dir>")
                path = ntpath.join(cwd, args[0])
                client.mkdir(share, path)
                _audit(state, "smb.shell.mkdir", (), target, {"share": share, "path": path}, "ok")
            elif cmd == "rmdir":
                if not args:
                    raise SmbError("usage: rmdir <dir>")
                path = ntpath.join(cwd, args[0])
                client.rmdir(share, path)
                _audit(state, "smb.shell.rmdir", (), target, {"share": share, "path": path}, "ok")
            elif cmd == "rm":
                if not args:
                    raise SmbError("usage: rm <file>")
                path = ntpath.join(cwd, args[0])
                client.delete(share, path)
                _audit(state, "smb.shell.rm", (), target, {"share": share, "path": path}, "ok")
            elif cmd == "rename":
                if len(args) != 2:
                    raise SmbError("usage: rename <old> <new>")
                old, new = ntpath.join(cwd, args[0]), ntpath.join(cwd, args[1])
                client.rename(share, old, new)
                _audit(state, "smb.shell.rename", (), target, {"share": share, "old": old, "new": new}, "ok")
            else:
                click.echo(f"unknown command: {cmd} (type 'help')")
        except SmbError as exc:
            click.secho(f"[x] {exc}", fg="red")
        except Exception as exc:  # impacket's own SessionError and friends
            click.secho(f"[x] {exc}", fg="red")


@click.command("smb")
@click.argument("target")
@click.option("--share", default=None, help="SMB share to start in (omit to pick interactively)")
@auth_options
@click.pass_context
def smb_shell(ctx, target, share, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip,
              kerberos, local_auth, no_pass):
    """froot smb TARGET [--share NAME] -u user -p pass — interactive SMB shell (smbclient-style)."""
    state: CliState = ctx.obj
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="smb.shell")

    client = SmbClient(target, auth)
    try:
        client.connect()
    except SmbError as exc:
        raise click.ClickException(str(exc))
    except Exception as exc:
        raise click.ClickException(f"SMB connection failed: {exc}")

    click.secho(f"[*] Connected to {target} as {auth.principal}", fg="green")
    try:
        if not share:
            shares = client.list_shares()
            click.echo("[*] Available shares:")
            for s in shares:
                click.echo(f"    {s.name}" + (f"  ({s.remark})" if s.remark else ""))
            share = click.prompt("[*] Share to use")
        _run_smb_shell(state, client, target, share)
    finally:
        client.close()


def _run_winrm_shell(state: CliState, client: WinrmClient, target: str) -> None:
    probe = client.run_ps("(Get-Location).Path")
    cwd = probe.std_out.strip() or "C:\\"
    click.secho(f"[*] evil-winrm-style shell on {target} — type 'exit' to quit.", fg="green")

    while True:
        try:
            line = click.prompt(f"PS {cwd}>", prompt_suffix=" ")
        except (EOFError, click.exceptions.Abort):
            break
        line = line.strip()
        if not line:
            continue
        if line.lower() in ("exit", "quit"):
            break

        # pywinrm's Session opens/closes a fresh remote shell on every call
        # (no persistent session like evil-winrm's), so there's no server-side
        # working directory to carry over — reassert it client-side on every
        # command instead (same trick non-interactive WinRM wrappers use).
        script = f"Set-Location -LiteralPath '{cwd}'; {line}"
        try:
            result = client.run_ps(script)
        except WinrmError as exc:
            click.secho(f"[x] {exc}", fg="red")
            continue

        if result.std_out:
            click.echo(result.std_out.rstrip())
        if result.std_err:
            click.secho(result.std_err.rstrip(), fg="red")
        _audit(
            state, "winrm.shell", ("T1059.001",), target, {"command": line},
            "ok" if result.status_code == 0 else f"exit={result.status_code}",
        )

        if line.split()[0].lower() in ("cd", "set-location", "chdir"):
            where = client.run_ps("(Get-Location).Path")
            cwd = where.std_out.strip() or cwd


@click.command("winrm")
@click.argument("target")
@click.option("--port", default=None, type=int, help="WinRM port (default: 5985, or 5986 with --ssl)")
@click.option("--ssl", "use_ssl", is_flag=True, default=False, help="use HTTPS instead of HTTP")
@auth_options
@click.pass_context
def winrm_shell(ctx, target, port, use_ssl, username, password, ask_pass, nt_hash, aes_key, domain,
                 dc_ip, kerberos, local_auth, no_pass):
    """froot winrm TARGET -u user -p pass — interactive remote-exec shell (evil-winrm-style)."""
    state: CliState = ctx.obj
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="winrm.shell")

    click.secho(
        f"\n[!] This opens an interactive remote-execution shell on {target} — every command runs "
        f"with {auth.principal}'s privileges until you type 'exit'.", err=True,
    )
    if not click.confirm("Proceed?", default=False):
        click.echo("aborted.")
        return

    client = WinrmClient(target, auth, port=port, use_ssl=use_ssl)
    try:
        client.connect()
    except WinrmError as exc:
        raise click.ClickException(str(exc))

    _audit(state, "winrm.shell", ("T1021.006",), target, {}, "session-opened")
    click.secho(f"[*] Connected to {target} as {auth.principal}", fg="green")
    try:
        _run_winrm_shell(state, client, target)
    finally:
        client.close()


FTP_HELP = (
    "ls [path] | cd <dir> | pwd | lcd <dir> | get <remote> [local] | put <local> [remote] | "
    "mkdir <dir> | rmdir <dir> | rm <file> | rename <old> <new> | help | exit"
)


def _run_ftp_shell(state: CliState, client: FtpClient, target: str) -> None:
    click.secho(f"[*] ftp-style shell on {target} — type 'help' for commands, 'exit' to quit.", fg="green")

    while True:
        try:
            cwd = client.pwd()
        except FtpError:
            cwd = "?"
        try:
            line = click.prompt(f"ftp {cwd}>", prompt_suffix=" ")
        except (EOFError, click.exceptions.Abort):
            break
        line = line.strip()
        if not line:
            continue
        cmd, *args = line.split()
        cmd = cmd.lower()

        try:
            if cmd in ("exit", "quit"):
                break
            elif cmd == "help":
                click.echo(FTP_HELP)
            elif cmd == "pwd":
                click.echo(cwd)
            elif cmd == "lcd":
                if not args:
                    raise FtpError("usage: lcd <local-dir>")
                os.chdir(args[0])
                click.echo(os.getcwd())
            elif cmd in ("ls", "dir"):
                path = args[0] if args else cwd
                for entry in client.list_dir(path):
                    click.echo(f"    {'[dir] ' if entry.is_dir else ''}{entry.name}")
            elif cmd == "cd":
                if not args:
                    raise FtpError("usage: cd <dir>")
                client.cwd(args[0])
            elif cmd == "get":
                if not args:
                    raise FtpError("usage: get <remote> [local]")
                remote = args[0]
                local = args[1] if len(args) > 1 else os.path.basename(remote)
                client.get_file(remote, local)
                click.echo(f"[+] downloaded {remote} -> {local}")
                _audit(state, "ftp.shell.get", ("T1039",), target, {"remote": remote}, "ok")
            elif cmd == "put":
                if not args:
                    raise FtpError("usage: put <local> [remote]")
                local = args[0]
                remote = args[1] if len(args) > 1 else os.path.basename(local)
                client.put_file(local, remote)
                click.echo(f"[+] uploaded {local} -> {remote}")
                _audit(state, "ftp.shell.put", ("T1105",), target, {"remote": remote}, "ok")
            elif cmd == "mkdir":
                if not args:
                    raise FtpError("usage: mkdir <dir>")
                client.mkdir(args[0])
                _audit(state, "ftp.shell.mkdir", (), target, {"path": args[0]}, "ok")
            elif cmd == "rmdir":
                if not args:
                    raise FtpError("usage: rmdir <dir>")
                client.rmdir(args[0])
                _audit(state, "ftp.shell.rmdir", (), target, {"path": args[0]}, "ok")
            elif cmd == "rm":
                if not args:
                    raise FtpError("usage: rm <file>")
                client.delete(args[0])
                _audit(state, "ftp.shell.rm", (), target, {"path": args[0]}, "ok")
            elif cmd == "rename":
                if len(args) != 2:
                    raise FtpError("usage: rename <old> <new>")
                client.rename(args[0], args[1])
                _audit(state, "ftp.shell.rename", (), target, {"old": args[0], "new": args[1]}, "ok")
            else:
                click.echo(f"unknown command: {cmd} (type 'help')")
        except FtpError as exc:
            click.secho(f"[x] {exc}", fg="red")
        except Exception as exc:  # ftplib's own error_perm/error_temp and friends
            click.secho(f"[x] {exc}", fg="red")


@click.command("ftp")
@click.argument("target")
@click.option("--port", default=21, type=int, help="FTP control port (default: 21)")
@auth_options
@click.pass_context
def ftp_shell(ctx, target, port, username, password, ask_pass, nt_hash, aes_key, domain, dc_ip,
              kerberos, local_auth, no_pass):
    """froot ftp TARGET [--port 21] -u user -p pass — interactive FTP shell (ftp(1)-style)."""
    state: CliState = ctx.obj
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="ftp.shell")

    client = FtpClient(target, auth, port=port)
    try:
        client.connect()
    except FtpError as exc:
        raise click.ClickException(str(exc))
    except Exception as exc:
        raise click.ClickException(f"FTP connection failed: {exc}")

    click.secho(f"[*] Connected to {target} — {client.welcome()}", fg="green")
    try:
        _run_ftp_shell(state, client, target)
    finally:
        client.close()
