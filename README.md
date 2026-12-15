# Froot — Phase 0: Core Foundation & Protocol Stack v1

Python implementation of the design in [DESIGN.md](DESIGN.md). This phase delivers
the roadmap's **P0** milestones only: the module/registry/engine core, the
credential & session store, the audit bus, the scope guard, a working CLI
skeleton implementing the grammar from §5, and a **protocol stack v1**
(LDAP + SMB, NTLM/pass-the-hash + Kerberos auth) validated by a handful of
read-only enumeration modules.

> Authorized testing only. Every network-touching command refuses to run
> without an engagement scope config (`-e/--engagement`), and `deny` always
> wins over `allow`. See DESIGN.md §8.

## What's here

```
froot/
  core/
    module.py     # Module/Impact/Phase/ModuleContext — the plugin contract
    registry.py    # auto-discovery + dependency resolution ("what can run now")
    engine.py       # scope-check -> confirm (if gated) -> run -> audit, per action
    scope.py         # EngagementConfig loader + ScopeGuard (allow/deny/window)
  store/
    credentials.py  # Credential + Session store (pass-the-hash/-ticket/-key resolution)
  model/
    graph.py          # SQLite-backed node/edge graph + BFS shortest-path
  audit/
    logger.py          # hash-chained JSONL audit log (tamper-evident)
  proto/
    auth.py             # AuthContext: NTLM / pass-the-hash / Kerberos resolution
    ldap_client.py       # LDAP stack (ldap3): anonymous / NTLM / Kerberos bind, search
    smb_client.py         # SMB stack (impacket SMBConnection): shares, auth
  modules/
    recon/domain.py        # recon.domain — rootDSE identification
    enum/ldap_users.py       # enum.ldap.users
    enum/ldap_groups.py       # enum.ldap.groups  (writes MemberOf edges)
    enum/ldap_computers.py     # enum.ldap.computers
    enum/smb_shares.py          # enum.smb.shares   (exercises the SMB leg)
  cli/
    main.py                      # froot <group> <action> [targets] [flags]
    auth_flags.py                  # shared -u/-p/-H/--aes/-k/... decorator
config/
  engagement.example.yaml           # copy this before running anything live
tests/                                # registry, scope guard, graph, audit — all offline
```

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Run the tests (no AD lab required)

```bash
python -m pytest -q
```

22 tests cover the registry's destructive-module dry-run gate, the scope
guard's allow/deny/window logic, graph upsert idempotency + shortest-path,
and the audit log's hash-chain tamper detection.

## Using it against a lab (e.g. GOAD)

1. Copy and edit the scope config:
   ```bash
   cp config/engagement.example.yaml config/my-engagement.yaml
   # set domains/networks/hosts to your lab, e.g. GOAD's lab.local
   ```
2. Point every command at it with `-e`:
   ```bash
   froot -e config/my-engagement.yaml recon domain dc01.lab.local -d lab.local -u svc_sql -A
   froot -e config/my-engagement.yaml enum all dc01.lab.local -d lab.local -u svc_sql -p 'P@ssw0rd!'
   froot -e config/my-engagement.yaml enum -all dc01.lab.local -d lab.local -u svc_sql -H :aad3b435b51404eeaad3b435b51404ee...
   froot -e config/my-engagement.yaml ldap query dc01.lab.local --filter '(adminCount=1)' -d lab.local -u svc_sql -A
   froot -e config/my-engagement.yaml acl from svc_sql --to DBAdmins -d lab.local
   ```
   `-p` always takes an explicit value; `-A/--ask-pass` prompts securely instead (it's a plain
   flag, so unlike the old "-p with no value" trick it can never swallow the next argument —
   see DESIGN.md §5.3 for why that mattered).

No lab was reachable from this environment to run a live LDAP/SMB round
trip, so the protocol stack is validated here by unit tests plus `--help`/
CLI wiring; it still needs a real DC/GOAD run to fully confirm before relying
on it operationally.

## Not in this phase

Everything past P0 in DESIGN.md's roadmap — the rest of enumeration (ACL
collection, AD CS template enumeration), credential access (kerberoast,
AS-REP roast, DCSync, secretsdump), lateral movement, privesc, and dominance
modules — is CLI-wired (the groups exist and show help) but intentionally
unimplemented. `froot adcs find` says so explicitly rather than pretending.
