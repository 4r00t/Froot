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
    smb_client.py         SmbClient (also backs the `froot smb` shell)
    winrm_client.py        WinrmClient, on pywinrm (backs the `froot winrm` shell)
    ftp_client.py           FtpClient, on stdlib ftplib (backs enum.ftp.shares and the `froot ftp` shell)
  modules/
    enum/ldap_users.py, ldap_groups.py, ldap_computers.py, smb_shares.py, ftp_shares.py
    access/set_password.py, add_group_member.py
  model/
    bh_acl.py              entrytype-aware ACE decoder (enum collect-bloodhound)
    bloodhound_collect.py  one-sweep LDAP collector
    bloodhound_export.py   BloodHound CE ingest-zip schema builder
  cli/
    auth_flags.py          -u/-p/-H/--aes/-k/... click options
    commands.py            wires enum/access/.../ldap/adcs, registers via register(cli)
    shells.py               `froot smb`/`froot winrm`/`froot ftp` interactive shells
```

`froot smb`/`froot winrm`/`froot ftp` aren't Modules — there's no single
finding to produce, just an open-ended REPL — so they're plain click
commands in `cli/shells.py`, not under `modules/`. `winrm_client.py` refuses `-H`
pass-the-hash outright (see its docstring): pywinrm's NTLM transport has no
verified hash-injection hook, and there's no WinRM-capable host reachable
from a dev box to test one against.

recon (domain.py), enum.ldap.acl, and the `acl` utility group were removed:
recon.domain only ever decorated the graph with a Domain node nothing else
required, and ACL-path analysis now lives in `enum collect-bloodhound` +
BloodHound CE rather than the old local-graph `acl from/to` pair. cred,
lateral, privesc, and dominance are reserved `Phase` values with no AD
modules registered yet — add a module under `modules/<phase>/` and list the
phase in `cli/commands.py`'s `MODULE_PHASES` to bring one back.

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
