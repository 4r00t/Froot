"""Interactive remote shells: `froot client smb` (smbclient-style), `froot
client ftp` (plain ftp(1)-style), `froot client rpcclient` (Impacket/Samba
rpcclient-style), `froot client mssql` (Impacket mssqlclient-style) —
grouped under one `client` command group since they're all "connect
somewhere and drive a REPL" tools, the same genre as the real
smbclient/ftp/rpcclient/mssqlclient binaries — and `froot winrm`
(evil-winrm-style)/`froot psexec` (impacket-psexec-style), both kept
top-level since they're remote-exec shells, not protocol clients in that
sense. Unlike the rest of the AD CLI, none of these are Modules — there's
no single `run()`/finding to produce, just a REPL that keeps issuing
operator-typed actions against one open connection — so they live here as
plain click commands, wired into `cli/commands.py::register()` the same
way the `ldap`/`adcs` utility groups are.

`psexec` is the interactive counterpart to the one-shot `lateral.psexec`
Module (`modules/lateral/psexec.py`) — same RemComSvc plumbing
(`proto/psexec_client.py`), but `open_shell()`/`send_line()`/
`close_shell()` keep ONE service/process alive for the whole session
instead of installing-and-uninstalling per command, exactly how Impacket's
own interactive psexec.py works (vs. its own one-shot invocation with a
command on the CLI).

`mssql` is the one exception to "we write our own REPL" (see smb/ftp/
rpcclient below): Impacket's own `examples.mssqlshell.SQLSHELL` is already
a large, battle-tested `cmd.Cmd` (enum_logins/xp_cmdshell/use_link/
impersonation/upload/download/...) that `mssqlclient.py` itself just hands
the live connection to — reimplementing that command set here would be
pure risk for zero benefit, so `mssql_shell` only owns the
AuthContext-to-TDS-login translation (`proto/mssql_client.py`) and then
hands off to SQLSHELL.cmdloop() directly, exactly like the reference tool.
"""
from __future__ import annotations

import ntpath
import os

import click
from impacket.examples.mssqlshell import SQLSHELL

from froot.cli.common import AliasGroup, CliState, CONTEXT_SETTINGS, require_scope, resolve_target, target_option
from froot.core.module import Impact
from froot.domains.ad.cli.auth_flags import auth_options, build_auth
from froot.domains.ad.proto.auth import AuthError
from froot.domains.ad.proto.ftp_client import FtpClient, FtpError
from froot.domains.ad.proto.mssql_client import MssqlClient, MssqlError
from froot.domains.ad.proto.psexec_client import PsexecClient, PsexecError
from froot.domains.ad.proto.rpc_client import RpcClient, RpcError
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
@target_option
@click.option("--share", default=None, help="SMB share to start in (omit to pick interactively)")
@auth_options
@click.pass_context
def smb_shell(ctx, target_ip, target_hostname, share, username, password, ask_pass, nt_hash, aes_key,
              domain, dc_ip, kerberos, local_auth, no_pass):
    """froot client smb -i ip|--hostname name [--share NAME] -u user -p pass — interactive SMB shell (smbclient-style)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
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


def _decode_winrm_stderr(raw: str) -> str:
    """pywinrm's `run_ps` hands back PowerShell's raw CLIXML-serialized error
    stream verbatim when it's actually the Verbose/Debug/Warning/Progress
    streams, not just Error — WinRM has no interactive host to render a
    progress bar against, so PowerShell dumps everything into stderr as one
    CLIXML document (e.g. "Preparing modules for first use" on the first
    command of a session is a Progress record, not an error). Pull out only
    the `<S S="Error">` lines; drop the rest so the shell doesn't paint
    routine progress/verbose noise red on every command."""
    if not raw.startswith("#< CLIXML"):
        return raw
    import re
    import xml.sax.saxutils as saxutils

    lines = re.findall(r'<S S="Error">(.*?)</S>', raw, re.DOTALL)
    text = "".join(saxutils.unescape(line) for line in lines)
    # CLIXML escapes control chars (CR/LF among them) as `_xHHHH_` rather
    # than literal bytes, to keep the surrounding document well-formed XML.
    return re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m.group(1), 16)), text)


def _run_winrm_shell(client: WinrmClient, target: str) -> None:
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
        err = _decode_winrm_stderr(result.std_err).rstrip() if result.std_err else ""
        if err:
            click.secho(err, fg="red")
        # No per-command _audit() call here (unlike smb/ftp's get/put/mkdir/
        # etc.): every typed line would print its own "[✓] winrm.shell ->
        # ... result=ok" status line, which is just noise in an interactive
        # shell — one command per audit line doesn't read like a shell
        # session. The "session-opened" record below (at connect time) is
        # the one durable audit entry for the whole shell.

        if line.split()[0].lower() in ("cd", "set-location", "chdir"):
            where = client.run_ps("(Get-Location).Path")
            cwd = where.std_out.strip() or cwd


@click.command("winrm")
@target_option
@click.option("--port", default=None, type=int, help="WinRM port (default: 5985, or 5986 with --ssl)")
@click.option("--ssl", "use_ssl", is_flag=True, default=False, help="use HTTPS instead of HTTP")
@auth_options
@click.pass_context
def winrm_shell(ctx, target_ip, target_hostname, port, use_ssl, username, password, ask_pass, nt_hash,
                 aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot winrm -i ip|--hostname name -u user -p pass — interactive remote-exec shell (evil-winrm-style)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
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
        f"\n[!] Opening an interactive remote-execution shell on {target} — every command runs "
        f"with {auth.principal}'s privileges until you type 'exit'.", err=True,
    )

    client = WinrmClient(target, auth, port=port, use_ssl=use_ssl)
    try:
        client.connect()
    except WinrmError as exc:
        raise click.ClickException(str(exc))

    _audit(state, "winrm.shell", ("T1021.006",), target, {}, "session-opened")
    click.secho(f"[*] Connected to {target} as {auth.principal}", fg="green")
    try:
        _run_winrm_shell(client, target)
    finally:
        client.close()


def _run_psexec_shell(client: PsexecClient, target: str) -> None:
    # No sleep-then-poll here (a first cut did, and it was unusably slow):
    # PsexecClient's stdout/stderr printer threads write straight to
    # stdout the instant RemCom delivers data, fully decoupled from this
    # loop — exactly how Impacket's own interactive psexec.py works. The
    # prompt is empty on purpose, same reason the reference tool's own
    # RemoteShell sets its prompt to a near-invisible '\x08': what the
    # operator should see is cmd.exe's own streamed-back prompt
    # (`C:\...>`), not a second synthetic one on top of it.
    client.open_shell()
    click.secho(f"[*] psexec-style shell on {target} — type 'exit' to quit.", fg="green")

    while True:
        try:
            line = click.prompt("", prompt_suffix="")
        except (EOFError, click.exceptions.Abort):
            break
        line = line.strip()
        if not line:
            continue
        if line.lower() in ("exit", "quit"):
            break
        client.send_line(line)

    result = client.close_shell()
    click.echo(f"[*] shell closed (errorCode={result.error_code}, returnCode={result.return_code})")


@click.command("psexec")
@target_option
@click.option("--service-name", default=None, help="service name to use (default: random)")
@auth_options
@click.pass_context
def psexec_shell(ctx, target_ip, target_hostname, service_name, username, password, ask_pass, nt_hash,
                  aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot psexec -i ip|--hostname name -u user -p pass — interactive remote-exec shell (impacket-psexec-style,
    runs cmd.exe as SYSTEM via a transient RemComSvc service)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="psexec.shell")

    click.secho(
        f"\n[!] Opening an interactive remote-execution shell on {target} as SYSTEM — every command runs "
        f"until you type 'exit'.", err=True,
    )

    client = PsexecClient(target, auth, service_name=service_name)
    try:
        client.connect()
    except PsexecError as exc:
        raise click.ClickException(str(exc))

    _audit(state, "psexec.shell", ("T1021.002", "T1569.002"), target, {}, "session-opened")
    click.secho(f"[*] Connected to {target} as {auth.principal} (service will run as SYSTEM)", fg="green")
    try:
        _run_psexec_shell(client, target)
    except PsexecError as exc:
        raise click.ClickException(str(exc))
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
@target_option
@click.option("--port", default=21, type=int, help="FTP control port (default: 21)")
@auth_options
@click.pass_context
def ftp_shell(ctx, target_ip, target_hostname, port, username, password, ask_pass, nt_hash, aes_key,
              domain, dc_ip, kerberos, local_auth, no_pass):
    """froot client ftp -i ip|--hostname name [--port 21] -u user -p pass — interactive FTP shell (ftp(1)-style)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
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


RPCCLIENT_HELP = (
    "srvinfo | netshareenum | lsaquery | enumdomusers | enumdomgroups | "
    "queryuser <name> | lookupnames <name> [name ...] | help | exit"
)


def _run_rpcclient_shell(state: CliState, client: RpcClient, target: str) -> None:
    click.secho(f"[*] rpcclient-style shell on {target} — type 'help' for commands, 'exit' to quit.", fg="green")

    while True:
        try:
            line = click.prompt("rpcclient $>", prompt_suffix=" ")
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
                click.echo(RPCCLIENT_HELP)
            elif cmd == "srvinfo":
                info = client.srvinfo()
                click.echo(f"    {info['name']}  {info['comment']}  Windows {info['version']}")
            elif cmd == "netshareenum":
                for s in client.netshareenum():
                    click.echo(f"    {s.name}" + (f"  ({s.remark})" if s.remark else ""))
            elif cmd == "lsaquery":
                info = client.lsaquery()
                click.echo(f"    Domain Name: {info['domain']}")
                click.echo(f"    Domain Sid: {info['sid']}")
            elif cmd == "enumdomusers":
                for u in client.enumdomusers():
                    click.echo(f"    user:[{u.name}] rid:[0x{u.rid:x}]")
            elif cmd == "enumdomgroups":
                for g in client.enumdomgroups():
                    click.echo(f"    group:[{g.name}] rid:[0x{g.rid:x}]")
            elif cmd == "queryuser":
                if not args:
                    raise RpcError("usage: queryuser <name>")
                u = client.queryuser(args[0])
                click.echo(f"    User Name   :   {u.username}")
                click.echo(f"    Full Name   :   {u.full_name}")
                click.echo(f"    Comment     :   {u.comment}")
                click.echo(f"    User RID    :   0x{u.rid:x}")
                click.echo(f"    Acct Control:   0x{u.user_account_control:08x}")
                click.echo(f"    Logon Count :   {u.logon_count}  Bad PW Count: {u.bad_password_count}")
            elif cmd == "lookupnames":
                if not args:
                    raise RpcError("usage: lookupnames <name> [name ...]")
                for name, sid in client.lookupnames(args).items():
                    click.echo(f"    {name} {sid}")
            else:
                click.echo(f"unknown command: {cmd} (type 'help')")
        except RpcError as exc:
            click.secho(f"[x] {exc}", fg="red")
        except Exception as exc:  # impacket's own DCERPCException and friends
            click.secho(f"[x] {exc}", fg="red")


@click.command("rpcclient")
@target_option
@auth_options
@click.pass_context
def rpcclient_shell(ctx, target_ip, target_hostname, username, password, ask_pass, nt_hash, aes_key,
                     domain, dc_ip, kerberos, local_auth, no_pass):
    """froot client rpcclient -i ip|--hostname name -u user -p pass — interactive DCE/RPC shell (Samba/Impacket rpcclient-style)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="rpcclient.shell")

    client = RpcClient(target, auth)
    try:
        client.connect()
    except RpcError as exc:
        raise click.ClickException(str(exc))
    except Exception as exc:
        raise click.ClickException(f"RPC connection failed: {exc}")

    click.secho(f"[*] Connected to {target} as {auth.principal}", fg="green")
    try:
        _run_rpcclient_shell(state, client, target)
    finally:
        client.close()


@click.command("mssql")
@target_option
@click.option("--db", "database", default=None, help="MSSQL database instance (default: server default/master)")
@click.option("--port", default=1433, type=int, help="target MSSQL port (default: 1433)")
@click.option("--windows-auth", is_flag=True, default=False,
              help="use Windows Authentication (NTLM) instead of SQL Server authentication")
@click.option("--show", "show_queries", is_flag=True, default=False, help="echo each query before running it")
@auth_options
@click.pass_context
def mssql_shell(ctx, target_ip, target_hostname, database, port, windows_auth, show_queries, username, password,
                 ask_pass, nt_hash, aes_key, domain, dc_ip, kerberos, local_auth, no_pass):
    """froot client mssql -i ip|--hostname name [--db NAME] [--windows-auth] -u user -p pass — interactive MSSQL shell (mssqlclient-style)."""
    state: CliState = ctx.obj
    target = resolve_target(target_ip, target_hostname)
    require_scope(state).check(target)
    try:
        auth = build_auth(
            username=username, password=password, ask_pass=ask_pass, nt_hash=nt_hash, aes_key=aes_key,
            domain=domain, dc_ip=dc_ip, kerberos=kerberos, local_auth=local_auth, no_pass=no_pass,
        )
    except AuthError as exc:
        raise click.ClickException(str(exc))
    auth.register_with_store(state.store, source_module="mssql.shell")

    client = MssqlClient(target, auth, port=port, database=database)
    try:
        client.connect(windows_auth=windows_auth)
    except MssqlError as exc:
        raise click.ClickException(str(exc))
    except Exception as exc:
        raise click.ClickException(f"MSSQL connection failed: {exc}")

    _audit(state, "mssql.shell", (), target, {}, "session-opened")
    click.secho(f"[*] Connected to {target} as {auth.principal}", fg="green")
    try:
        # Hand off straight to Impacket's own shell (see module docstring)
        # rather than reimplementing its command set.
        SQLSHELL(client.conn, show_queries).cmdloop()
    finally:
        client.close()


@click.group("client", cls=AliasGroup, context_settings=CONTEXT_SETTINGS)
def client_group():
    """Interactive protocol clients: smb/ftp/rpcclient/mssql (smbclient/ftp/rpcclient/mssqlclient-style shells)."""


client_group.add_command(smb_shell)
client_group.add_command(ftp_shell)
client_group.add_command(rpcclient_shell)
client_group.add_command(mssql_shell)
