# AD domain (owned by you)

This is every module, protocol client, and CLI command that existed before
the AD/web split — moved here unchanged, with only import paths updated.
Behavior is identical to before the split; `git diff` (once this is in a
real repo) on this directory should show only `froot.proto.*`/
`froot.modules.*`/`froot.model.bloodhound_*`/`froot.cli.auth_flags` import
paths turning into `froot.domains.ad.*` ones.

## Layout

```
froot/domains/ad/
  proto/
    auth.py              AuthContext — NTLM/Kerberos/pass-the-hash/-key
    ldap_client.py        LdapClient
    smb_client.py         SmbClient (also backs the `froot client smb` shell)
    winrm_client.py        WinrmClient, on pywinrm (backs the `froot winrm` shell)
    ftp_client.py           FtpClient, on stdlib ftplib (backs enum.ftp.shares and the `froot client ftp` shell)
    rpc_client.py           RpcClient, real SAMR/LSARPC/SRVSVC over DCE/RPC (backs the `froot client rpcclient` shell)
    kerberos_client.py      AS-REQ/TGS-REQ primitives on impacket.krb5 (backs modules/kerberos/*)
    mssql_client.py          MssqlClient, on impacket.tds (login only — backs the `froot client mssql` shell)
    smbexec_client.py        SmbexecClient, SCMR service + admin-share output redirect (backs lateral.smbexec)
    psexec_client.py         PsexecClient, on impacket's RemComSvc/ServiceInstall (backs lateral.psexec AND the `froot psexec` shell)
    wmiexec_client.py        WmiexecClient, Win32_Process.Create over DCOM (backs lateral.wmiexec)
    dcomexec_client.py       DcomexecClient, MMC20/ShellWindows/ShellBrowserWindow over DCOM (backs lateral.dcomexec)
    ticketer.py              Ticketer/ForgedTicket/save_ticket — golden/silver/diamond ticket forging (backs kerberos.ticketer)
  modules/
    enum/ldap_users.py, ldap_groups.py, ldap_computers.py, smb_shares.py, ftp_shares.py, lookup_sid.py
    rpc/set_password.py, add_group_member.py, owner_edit.py
    kerberos/as_reproasting.py, kerberoasting.py, password_spray.py, get_tgt.py, get_st.py, ticketer.py
    lateral/smbexec.py, psexec.py, wmiexec.py, dcomexec.py
  model/
    bh_acl.py              entrytype-aware ACE decoder (enum collect-bloodhound)
    bloodhound_collect.py  one-sweep LDAP collector
    bloodhound_export.py   BloodHound CE ingest-zip schema builder
  cli/
    auth_flags.py          -u/-p/-H/--aes/-k/... click options
    commands.py            wires enum/rpc/kerberos/exec/.../ldap/adcs, registers via register(cli)
    shells.py               `froot client` group (smb/ftp/rpcclient) + top-level `froot winrm`/`psexec`
```

Every AD command takes its target via `-i/--ip <addr>` or `--hostname <name>`
(`froot/cli/common.py::target_option`/`resolve_target`) — never a bare
positional argument, and never both at once. `-H` stays reserved for
`-H/--hash` (pass-the-hash, `auth_flags.py`), which is why the hostname
flag has no short form. This also dropped multi-target sweeps in one
invocation (`froot enum ldap-users ip1 ip2` no longer works) — one
target per invocation now, matching how the `client`/`winrm`/`psexec`
shells already worked.

`froot client smb`/`ftp`/`rpcclient`/`mssql` and `froot winrm`/`psexec`
aren't Modules — there's no single finding to produce, just an open-ended
REPL — so they're plain click commands in `cli/shells.py`, not under
`modules/`. `psexec` is the interactive counterpart to the one-shot
`lateral.psexec` Module: same `PsexecClient`/RemComSvc plumbing, but
`open_shell()`/`send_line()`/`close_shell()` (proto/psexec_client.py) keep
ONE service/process alive for the whole session — installing and
uninstalling a service per typed line, the way a naive port of `exec()`
would have, is exactly what made the first cut hang (see below).
smb/ftp/rpcclient/mssql are grouped under one `client` command
(`shells.py::client_group`) since they're all "connect and drive a REPL"
protocol clients in the same genre as the real
smbclient/ftp/rpcclient/mssqlclient binaries; `winrm` stayed top-level
since it's a remote-exec shell, a different category. `mssql` is the one
client that doesn't get its own hand-rolled REPL: `mssql_client.py` only
owns the AuthContext→TDS-login translation, then hands the live connection
straight to Impacket's own `examples.mssqlshell.SQLSHELL` — already a
large, tested `cmd.Cmd` (enum_logins/xp_cmdshell/use_link/impersonation/
upload/download/...) that `mssqlclient.py` itself just drives the same way.
`winrm_client.py` refuses `-H` pass-the-hash outright (see its docstring):
pywinrm's NTLM transport has no verified hash-injection hook, and there's no
WinRM-capable host reachable from a dev box to test one against.

The `rpc` CLI group (`froot rpc set-password`/`add-member`/`owner-edit`) is
still built from the shared core `Phase.ACCESS` enum — only its displayed
name changed (see `cli/commands.py`'s `PHASE_GROUP_NAMES`), since that enum
is shared with the web domain and isn't AD's to rename. Don't confuse it
with `froot client rpcclient`: that's a different, unrelated command — an
interactive shell over real DCE/RPC (SAMR/LSARPC/SRVSVC), not an ACL-abuse
module.

`rpc.owner-edit` (mirrors Impacket's owneredit.py) reads or overwrites a
principal's `nTSecurityDescriptor` OwnerSid by abusing WriteOwner —
`LdapClient.get_owner_sid()`/`set_owner()`/`resolve_sid()`
(proto/ldap_client.py), same ACL-abuse-over-LDAPS lineage as
`set_password()`/`add_group_member()`. `--action` defaults to `read`
(same default as owneredit.py — taking ownership is usually step one of a
longer chain, not something to do by accident), but the module is
STATE_CHANGING regardless of `--action`: the engine's confirmation gate
(DESIGN.md §8.2) only ever looks at `Module.impact`, a module-level
property, never at the params a given invocation happened to pass.

recon (domain.py), enum.ldap.acl, and the `acl` utility group were removed:
recon.domain only ever decorated the graph with a Domain node nothing else
required, and ACL-path analysis now lives in `enum collect-bloodhound` +
BloodHound CE rather than the old local-graph `acl from/to` pair. privesc
is still a reserved `Phase` value with no AD modules registered yet — add a
module under `modules/<phase>/` and list the phase in `cli/commands.py`'s
`MODULE_PHASES` to bring one back. `cred` (`Phase.CREDACCESS`) got its
first modules — `kerberos.as-reproasting`, `kerberos.kerberoasting`,
`kerberos.password-spray`, `kerberos.get-tgt`, `kerberos.get-st`,
`kerberos.ticketer` — all raw Kerberos AS-REQ/TGS-REQ (or, for ticketer,
pure local crypto) techniques, displayed as the `froot kerberos` group
(not "roasting": that stopped fitting once password-spray, which
produces no crackable ticket, joined the two roast modules — see
`PHASE_GROUP_NAMES`). `enum.lookup-sid` (brute-forces RIDs over LSAT,
mirrors Impacket's lookupsid.py) uses
`RpcClient.account_domain_sid()`/`lookup_sids()` (proto/rpc_client.py) the
same way the `rpcclient` shell does.

`kerberos.get-tgt` (mirrors Impacket's getTGT.py) requests a TGT — or,
with `--service`, a Service Ticket directly through the AS-REQ — for
whatever credential the operator already supplied, and saves it as a
ccache file (`kerberos_client.get_tgt()`/`save_ccache()`) ready for
`-k/--kerberos` (`KRB5CCNAME`) on any other command. No PKINIT/certificate
support, unlike getTGT.py itself — that would need a certificate-handling
story this project doesn't have yet. READ_ONLY: nothing is written to
AD, only the local ccache file.

`kerberos.get-st` (mirrors Impacket's getST.py) requests a Service Ticket
for `--spn`, or — with `--impersonate` — performs S4U2Self then S4U2Proxy
to abuse constrained delegation: it impersonates `--impersonate` to
itself, then trades that for a ticket to `--spn` *as* that user, which
only succeeds if the account authenticating here actually holds
constrained-delegation rights to `--spn` (the KDC refuses it otherwise —
`KDC_ERR_BADOPTION` means no delegation rights, `KDC_ERR_S_PRINCIPAL_
UNKNOWN` means `--impersonate` doesn't exist). `--self` stops after
S4U2Self (a ticket to yourself, impersonating someone else — not yet
usable against `--spn`). Builds the TGS-REQ/S4U padata by hand
(`kerberos_client._s4u2self()`/`_s4u2proxy()`) since nothing in this
impacket version exposes S4U as a reusable function the way
`getKerberosTGS()` exists for a plain TGS-REQ. getST.py's DMSA/U2U/
`-additional-ticket`/`-altservice`/`-force-forwardable`/`-renew` flags
aren't implemented — niche delegation/legacy-crypto-bypass scenarios out
of scope for this first pass. READ_ONLY, same reasoning as get-tgt.

`kerberos.ticketer` (mirrors Impacket's ticketer.py) forges a golden
ticket (a TGT, from the krbtgt account's own NT hash/AES key —
`--key-nthash`/`--key-aes`) or, with `--spn`, a silver ticket (a Service
Ticket for that SPN, from the target service account's own secret
instead). Either way it's a real, valid-looking PAC-bearing ticket built
entirely with local crypto (`proto/ticketer.py`'s `Ticketer`, porting
ticketer.py's PAC-construction/signing pipeline almost line for line —
`pac.sign_pac()` does the actual signature computation) — no traffic to
the KDC at all unless `--request` is also given, which fetches a real
template TGT/TGS first (needing a legitimate `-u`/`-p` or `-H`) and
customizes only its PAC: a *diamond* ticket, stealthier since every other
field matches something the KDC actually issued, including preserving
the real PAC_REQUESTOR/PAC_ATTRIBUTES fields where a fully-patched KDC
(KB5008380/KB5020009) would otherwise reject a forged one with
`KDC_ERR_TGT_REVOKED`. `--groups`/`--extra-sid`/`--user-id` control the
forged PAC's group membership and RID. Not implemented: ticketer.py's
`-impersonate` (Sapphire ticket — S4U2Self+U2U PAC extraction/
re-signing, a materially different and much more involved attack) and
its `-keytab`/`-extra-pac` conveniences. READ_ONLY, same reasoning as
get-tgt/get-st — forging writes nothing to AD, and `--request` only ever
requests a ticket, never modifies one.

`lateral` (`Phase.LATERAL`) got its first modules too —
`lateral.smbexec`/`psexec`/`wmiexec`/`dcomexec`, displayed as the `froot
exec` group (not the bare "lateral": all four are "run one command on the
target" techniques, same genre as Impacket's own smbexec.py/psexec.py/
wmiexec.py/dcomexec.py, which is exactly what each mirrors). All four are
STATE_CHANGING — a real process runs on the target — so (unlike the
read-only enum modules) they're never picked up by `froot exec all`
(`core/registry.py::by_phase` only returns READ_ONLY modules there) and
always go through the engine's confirmation gate. They differ in what
runs the command and how output comes back:
- `smbexec`/`psexec` create a Windows service (SCMR / Impacket's own
  RemComSvc respectively) — noisier (service create/start/delete events),
  but `psexec` alone runs the command as SYSTEM rather than as the
  authenticated user.
- `wmiexec`/`dcomexec` use WMI's `Win32_Process.Create` and a stock DCOM
  automation object's `ExecuteShellCommand`/`ShellExecute`
  (MMC20.Application/ShellWindows/ShellBrowserWindow, selectable via
  `--object`) respectively — no service, so quieter, but both run as the
  authenticated user and `dcomexec` can't use Kerberos at all (see
  `proto/dcomexec_client.py`'s docstring — the DCOM objects are hosted in
  the caller's own session and don't accept HOST/<target> service
  tickets).
- `smbexec`/`wmiexec`/`dcomexec` all redirect stdout/stderr into a file on
  an admin share (`--share`, default `C$`/`ADMIN$`) and read it back over
  SMB; `psexec`'s RemComSvc streams output over its own named pipes
  instead, so it has no `--share` option.

RemComSvc also creates a *stdin* pipe, and — found the hard way, live
against GOAD — blocks internally until a client connects to it, before it
ever runs the command or replies on the main pipe; `exec()` has nothing to
type (one-shot), so it just connects and immediately closes that pipe,
which is enough to unblock the service. Miss this step and the whole
call hangs forever on the main-pipe read. `psexec_client.py`'s
`open_shell()`/`send_line()`/`close_shell()` reuse the same
service/pipe setup to back the real interactive `froot psexec` shell
(cli/shells.py) — there, stdin stays open for the life of the session and
`send_line()` writes each typed line into it, same as Impacket's own
interactive psexec.py. A first cut of the shell read stdout/stderr by
sleeping then polling a buffer after every line — found unusably slow
live against GOAD, since it added a fixed delay to every single command.
`_ShellOutputPipe` (vs. `exec()`'s buffered `_PipeReader`) fixes that by
printing straight to stdout the instant RemCom delivers data, on its own
background thread, fully decoupled from the input loop — exactly how
Impacket's own `RemoteStdOutPipe`/`RemoteStdErrPipe` work.

`froot/model/graph.py` (Node/Edge/GraphStore/NodeKind/INTERESTING_RIGHTS)
stays in core, not here — it's the shared attack-graph store both domains
write into (see `froot/domains/web/README.md` for why).

## Adding a module

Same convention as before the split: a new file under
`modules/<phase>/<name>.py` with id `"<phase>.<name>"` (no `web.` prefix —
that's reserved for the web domain so the two can share `core.module.Phase`
without id collisions), calling `default_registry.register(...)` at import
time. It's auto-discovered by `core/registry.py` walking
`froot.domains.ad.modules`; nothing in `cli/main.py` or `cli/commands.py`
needs to change.
