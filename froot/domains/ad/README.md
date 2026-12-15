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
    smb_client.py         SmbClient
  modules/
    recon/domain.py
    enum/ldap_users.py, ldap_groups.py, ldap_computers.py, ldap_acl.py, smb_shares.py
    access/set_password.py, add_group_member.py
  model/
    bh_acl.py              entrytype-aware ACE decoder (enum collect-bloodhound)
    bloodhound_collect.py  one-sweep LDAP collector
    bloodhound_export.py   BloodHound CE ingest-zip schema builder
  cli/
    auth_flags.py          -u/-p/-H/--aes/-k/... click options
    commands.py            wires recon/enum/access/.../ldap/acl/adcs, registers via register(cli)
```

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
