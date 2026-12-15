# Froot — Modular Active Directory Penetration Testing Framework

**Design & Engineering Document**
*For authorized red team engagements and internal security testing only.*

> Scope note: This document is architecture and engineering guidance. It deliberately does **not** contain ready-to-run exploit code, offsets, or weaponized payloads. Technique descriptions are at the level needed to design module boundaries and data models.

---

## Table of Contents

1. [Design Goals & Principles](#1-design-goals--principles)
2. [Architecture](#2-architecture)
3. [Module Breakdown by Phase](#3-module-breakdown-by-phase)
4. [Reference Tool Mapping (Feature Parity)](#4-reference-tool-mapping-feature-parity)
5. [CLI Design & Usage](#5-cli-design--usage)
6. [Implementation Plan](#6-implementation-plan)
7. [Hardest Technical Challenges](#7-hardest-technical-challenges)
8. [Safety & Scope Controls](#8-safety--scope-controls)
9. [Prioritized Roadmap](#9-prioritized-roadmap)

---

## 1. Design Goals & Principles

| Principle | Rationale |
|-----------|-----------|
| **Modular / plugin-first** | Each technique is an isolated, independently testable unit. New techniques ship without touching the core. |
| **Shared state, not shared code** | Modules communicate through a common data model and credential/session store — never by calling each other directly. Keeps coupling low. |
| **Protocol libraries are first-class** | SMB/RPC/LDAP/Kerberos/HTTP stacks are shared services, not duplicated per module. |
| **Everything is attributable** | Every action is logged with operator, timestamp, target, and technique ID (ATT&CK-mapped). Non-optional. |
| **Safe by default** | Destructive/high-impact actions require explicit confirmation and are gated by scope allowlisting. "Dry run" is the default where feasible. |
| **Engagement-ready output** | Data model and logs are structured so findings, graphs, and timelines are generated for reporting without manual collation. |

---

## 2. Architecture

### 2.1 Layered Overview

```
┌─────────────────────────────────────────────────────────────┐
│  Interfaces:  CLI  │  REST/gRPC API  │  TUI/Web console       │
├─────────────────────────────────────────────────────────────┤
│  Orchestration Engine                                         │
│   - Module registry & dependency resolver                     │
│   - Task scheduler (async, concurrency-limited per host)      │
│   - Scope guard (allowlist enforcement) + confirmation broker │
├─────────────────────────────────────────────────────────────┤
│  Module Plugins  (recon │ enum │ access │ credaccess │ …)     │
├─────────────────────────────────────────────────────────────┤
│  Shared Services                                              │
│   - Credential/Session Store     - Protocol stacks           │
│   - Common Data Model (graph)    - Logging/Audit bus          │
│   - Loot store                   - Config / scope definition  │
├─────────────────────────────────────────────────────────────┤
│  Protocol Stacks:  SMB │ MS-RPC (DCE/RPC) │ LDAP │ Kerberos  │
│                    │ HTTP(S) │ WinRM │ TLS/PKI               │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 Core Components

**Module system.** A module is a class implementing a stable interface:

```
Module:
  id            : stable identifier, e.g. "enum.ldap.users"
  phase         : enum (RECON, ENUM, ACCESS, CREDACCESS, LATERAL, PRIVESC, DOMINANCE)
  attack_ids    : ["T1087.002", ...]        # MITRE ATT&CK mapping
  requires      : capabilities/inputs needed (e.g. VALID_CREDENTIAL, LDAP_REACHABLE)
  produces      : entity/edge types it may add to the data model
  impact        : READ_ONLY | STATE_CHANGING | DESTRUCTIVE
  run(context)  : executes; yields Findings + DataModel mutations
  dry_run(ctx)  : describes what it WOULD do (for DESTRUCTIVE/STATE_CHANGING)
```

The **registry** auto-discovers modules; the **dependency resolver** uses `requires`/`produces` to order execution and to answer "what can I run now given current loot?" This gives you attack-path *automation* rather than a menu of scripts.

**Credential & session store.** Single source of truth for every secret and live connection:
- Credential material: cleartext passwords, NT hashes, AES keys, Kerberos tickets (TGT/TGS), certificates/PFX, raw secrets.
- Provenance on every credential: where it came from, which module, confidence, validity window.
- Live sessions: authenticated SMB/LDAP/WinRM handles, keyed by `(target, principal, protocol)` and reused across modules (connection pooling).
- Pass-the-* support is a store concern: a module asks for "any usable auth to host X" and the store returns the best available (ticket > AES key > NT hash > password).

**Common data model (the graph).** Model AD as a typed property graph — this *is* the BloodHound-style abstraction and should be the backbone:
- **Nodes:** Domain, Host/Computer, User, Group, GPO, OU, Container, Cert Template, CA, Trust.
- **Edges (ACL/relationship):** MemberOf, AdminTo, HasSession, GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns, ForceChangePassword, AddMember, AllowedToDelegate, CanRDP, CanPSRemote, DCSync, Enroll, TrustedBy, etc.
- Every enumeration module *writes into this graph*; path-finding (shortest path to Domain Admins, to a Tier-0 asset) is a query over it.
- Backing store: embedded graph (e.g. an embedded Neo4j-compatible or a Postgres+recursive-CTE model for portability). Keep a storage abstraction so the engine isn't married to one DB.

**Unified logging / audit bus.** Structured events (JSON lines) on a pub/sub bus with two sinks:
1. *Operator log* — human-readable activity.
2. *Audit log* — immutable, append-only, per-action record: operator identity, UTC timestamp, target, module id, ATT&CK id, parameters (secrets redacted), result, and a scope-check verdict. This is the evidentiary record for the engagement report.

**Loot store.** Files, hashes dumps, screenshots, extracted secrets — content-addressed, tagged by host/engagement.

### 2.3 Key Design Decisions & Justifications

- **Graph-centric data model over flat tables** — AD attacks are fundamentally about *paths and relationships*; a graph makes "is there a path from this foothold to Tier-0?" a first-class query and unifies enumeration output with planning.
- **Protocol stacks as shared libraries** — Kerberoasting, DCSync, and SMB enumeration all need DCE/RPC + Kerberos; duplicating that per module is the #1 source of bugs. Build/validate one stack, reuse everywhere.
- **`impact` + `dry_run` on every module** — makes the safety layer mechanical rather than per-module discipline. The engine refuses to run `DESTRUCTIVE` without confirmation and scope match.
- **Provenance everywhere** — red team reports live or die on "how did you get here"; capturing it at collection time is nearly free, reconstructing it later is painful.

---

## 3. Module Breakdown by Phase

> Protocols/APIs listed are the *surfaces* a module operates against, to scope the protocol-stack work. No exploitation specifics are included.

### 3.1 Reconnaissance
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `recon.dns` | DNS/SRV record discovery, DC location, zone data | DNS, LDAP ping |
| `recon.netblock` | Host discovery, port/service sweep | ICMP, TCP, SMB/LDAP/Kerberos port probes |
| `recon.domain` | Domain/forest identification, naming contexts | LDAP (anonymous/null where allowed), CLDAP |

### 3.2 Enumeration
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `enum.ldap.*` | Users, groups, computers, OUs, GPOs, SPNs, descriptions, UAC flags, trusts | LDAP/LDAPS, ADWS |
| `enum.smb.shares` | Share enumeration, readable/writable shares, spidering | SMB2/3 (MS-SMB2) |
| `enum.rpc.*` | SAMR user/group enumeration, LSARPC lookups, pass-policy | MS-RPC (SAMR, LSARPC) |
| `enum.sessions` | Logged-on users, session/loggedon enumeration | MS-SRVS, MS-WKST (RPC) |
| `enum.localadmin` | Local admin membership collection | MS-SAMR, MS-RRP over RPC |
| `enum.acl` | DACL/ACE collection for the graph (the BloodHound collector) | LDAP (security descriptors) |
| `enum.adcs` | CA + certificate template enumeration | LDAP, MS-ICPR / certificate services |
| `enum.gpo` | GPO contents, linked OUs, restricted groups | SMB (SYSVOL), LDAP |
| `enum.trusts` | Domain/forest trust mapping | LDAP, Kerberos referrals |

### 3.3 Initial Access
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `access.spray` | Password spraying (lockout-aware, policy-driven pacing) | Kerberos pre-auth, LDAP, SMB |
| `access.asrep` | AS-REP roasting (accounts w/o pre-auth) → offline crack handoff | Kerberos AS-REQ/REP |
| `access.authcheck` | Credential validation across protocols | SMB, LDAP, WinRM, Kerberos |

### 3.4 Credential Access
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `cred.kerberoast` | SPN ticket request → offline crack handoff | Kerberos TGS-REQ/REP |
| `cred.dcsync` | Directory replication secret extraction *(DESTRUCTIVE-tier/high-impact gate)* | MS-DRSR (DRSUAPI) over RPC |
| `cred.secretsdump` | SAM/LSA/NTDS secret extraction from a host | MS-RRP, MS-SCMR, remote registry, SMB |
| `cred.adcs` | Certificate-based credential abuse (ESC-class) enumeration & request flows | MS-ICPR, LDAP, PKINIT |
| `cred.lsa` | In-memory secret access (delegated to agent/loader) | (host-local; agent concern) |

### 3.5 Lateral Movement
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `lateral.exec.smb` | Service/scheduled-task based remote execution | MS-SCMR, MS-TSCH over RPC/SMB |
| `lateral.exec.wmi` | WMI remote execution | MS-WMI/DCOM |
| `lateral.exec.winrm` | WinRM/PSRemoting execution | WinRM (SOAP/HTTP) |
| `lateral.passthe` | Pass-the-hash / -ticket / -key brokered via cred store | SMB, Kerberos |
| `lateral.delegation` | Constrained/unconstrained/RBCD abuse workflows | Kerberos (S4U), LDAP |

### 3.6 Privilege Escalation (domain)
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `privesc.acl` | ACL abuse paths (GenericAll/WriteDacl/etc.) → concrete actions | LDAP |
| `privesc.adcs` | AD CS escalation template abuse | MS-ICPR, LDAP, PKINIT |
| `privesc.delegation` | Delegation-based escalation to Tier-0 | Kerberos (S4U2Self/Proxy), LDAP |
| `privesc.gpo` | GPO-based privilege abuse | SMB (SYSVOL), LDAP |

### 3.7 Domain Dominance
| Module | Technique | Protocols / APIs |
|--------|-----------|------------------|
| `dominance.goldensilver` | Golden/Silver ticket forging *(DESTRUCTIVE-tier gate)* | Kerberos |
| `dominance.dcsync` | Full domain secret extraction *(gate)* | MS-DRSR |
| `dominance.persistence` | AdminSDHolder, DCShadow, cert-based persistence *(gate)* | LDAP, MS-DRSR |
| `dominance.trusts` | Cross-trust escalation (SID history, trust keys) | Kerberos, LDAP |

---

## 4. Reference Tool Mapping (Feature Parity)

| Froot module group | Consolidates / replaces | Parity target |
|--------------------|-------------------------|---------------|
| `enum.acl`, graph model, path-finding | **BloodHound / SharpHound** | ACL collection + attack-path analysis |
| Protocol stacks + `cred.*`, `lateral.exec.*`, `enum.rpc.*` | **Impacket** (secretsdump, (w)miexec, (smb/atexec), GetUserSPNs, GetNPUsers, (n)tlmrelayx) | SMB/RPC/Kerberos primitives & execution |
| `cred.kerberoast`, `access.asrep`, `lateral.passthe`, delegation, ticket forging | **Rubeus** | Kerberos abuse suite |
| `enum.adcs`, `cred.adcs`, `privesc.adcs` | **Certipy** | AD CS enumeration & ESC abuse |
| `access.spray`, `enum.*`, `lateral.exec.*`, multi-protocol auth | **CrackMapExec / NetExec** | Swiss-army protocol execution & spraying |
| `enum.ldap.*`, `enum.sessions`, `enum.localadmin`, `privesc.acl` | **PowerView / SharpView** | Domain enumeration & ACL recon |
| `cred.secretsdump`, `cred.lsa` | **Mimikatz** (remote-safe subset) + Impacket secretsdump | Secret extraction |
| Orchestration + session/cred store | **Cobalt Strike / Sliver** (coordination concepts only) | Session management, not C2 implant |

---

## 5. CLI Design & Usage

The CLI follows a **`froot <module-group> <action> [targets] [flags]`** grammar — verb-first and consistent across every group, so once an operator learns one group they know them all. It borrows the ergonomics of **NetExec** (protocol + target + auth flags), **BloodHound/SharpHound** (`all` collection), **Certipy** (`find -vulnerable`), and **PowerView/Rubeus** (named actions).

### 5.1 Grammar & the `all` convention

```
froot <group> <action> [target ...] [flags]
```

- **Groups** map to the data model / phases: `recon enum access cred lateral privesc dominance` plus protocol/utility groups `ldap smb adcs acl graph`.
- **`all`** runs every safe (read-only) action in that group. Both spellings are accepted and equivalent:

```bash
froot enum all        # verb form
froot enum -all       # flag form (alias of `all`)
froot enum --all      # long form
```

`all` only auto-runs modules whose `impact` is `READ_ONLY`. State-changing/destructive modules are never swept in by `all` — they must be named explicitly and pass the safety gate (see §8).

```bash
# Examples
froot recon all 10.10.0.0/16 -d lab.local --dc-ip 10.10.0.10
froot enum all -d lab.local -u svc_sql -p 'P@ss' --dc-ip 10.10.0.10
froot enum users -d lab.local -u svc_sql -p 'P@ss'          # single module
froot cred kerberoast -d lab.local -u svc_sql -p 'P@ss' -o roast.hashcat
```

### 5.2 Help menu (global and per-module)

Help is available at every level. `-h` / `--help` on any group or action prints its own menu — synopsis, the flags it accepts, its `impact` tier, its ATT&CK IDs, and the reference tool it mirrors.

```bash
froot -h                 # top-level: lists all groups + global flags
froot enum -h            # group: lists every enum action + shared auth flags
froot enum acl -h        # module: full synopsis for one module
froot adcs find -h
```

Example module help (`froot cred kerberoast -h`):

```
froot cred kerberoast — request Kerberos service tickets (SPNs) for offline cracking

  SYNOPSIS
    froot cred kerberoast [auth flags] [--spn <name>] [-o <file>] [--format hashcat|john]

  IMPACT      READ_ONLY        ATT&CK  T1558.003        MIRRORS  Rubeus kerberoast / Impacket GetUserSPNs

  OPTIONS
    --spn <name>        target a single SPN (default: all kerberoastable accounts)
    -o,  --out <file>   write crackable hashes to file
         --format       output format for the cracker handoff (default: hashcat)

  AUTH FLAGS            see `froot -h` (NTLM / pass-the-hash / Kerberos)
```

Every module self-documents from its metadata (`id`, `impact`, `attack_ids`, `requires`, `MIRRORS`), so help text can never drift from behavior.

### 5.3 Authentication flags (shared by every module)

Auth is a cross-cutting concern resolved by the credential store (§2.2), so the same flags work on every group. **NTLM** (password and pass-the-hash) and **Kerberos** are both first-class:

```
  -u, --username <user>
  -p, --password <pass>       NTLM password. Always takes an explicit value.
  -A, --ask-pass               prompt for the password securely (no echo) instead
                              of passing it via -p — never touches argv/history.
  -H, --hash [LM:]<NT>        pass-the-hash (NTLM). Accepts ":<NT>" or "<LM>:<NT>".
  -d, --domain <fqdn>
      --dc-ip <ip>            target DC (skips DC auto-location)
      --local-auth            authenticate against the host's local SAM, not the domain
  -k, --kerberos              use Kerberos (TGT from ccache / KRB5CCNAME)
      --aes <key>             Kerberos AES128/256 key (pass-the-key)
      --no-pass               anonymous / null session
```

- **NTLM auth** is the default when `-p` or `-H` is supplied. `-H :<NThash>` performs pass-the-hash with no plaintext ever required.
- **`-p` always takes an explicit value; `-A/--ask-pass` is the secure-prompt flag.** An earlier revision let bare `-p` (no value) trigger the prompt, via click's optional-value option pattern — but that is fundamentally ambiguous for a space-separated CLI option: the parser cannot distinguish "the user meant `-p` to take no value" from "the very next token (e.g. the target hostname) *is* the value" whenever that token doesn't start with `-`. Verified concretely: `-p 10.0.0.1 <target...>` silently consumed the target as the password instead of prompting. `-A/--ask-pass` is a plain boolean flag that can never consume another token, so it closes the ambiguity entirely; `-p` and `-A` are mutually exclusive.
- Resolution order when multiple are present: Kerberos ticket → AES key → NT hash → password, matching the store's "best credential for target" logic.

### 5.4 Custom LDAP queries

The `ldap` group exposes the raw directory for operators who need a filter the built-in modules don't cover (mirrors PowerView's ad-hoc querying):

```bash
froot ldap query  --filter '(&(objectClass=user)(adminCount=1))' \
                  --attributes samaccountname,memberof,useraccountcontrol \
                  -d lab.local -u svc_sql -p 'P@ss' --dc-ip 10.10.0.10

froot ldap query  --filter '(servicePrincipalName=*)' --attributes samaccountname,servicePrincipalName
froot ldap search --base 'OU=Servers,DC=lab,DC=local' --scope subtree --filter '(objectClass=computer)'
```

- `--filter` takes any RFC 4515 LDAP filter; `--attributes` selects returned attributes (default: a sensible set; `*` for all).
- `--base` / `--scope` (`base|onelevel|subtree`) control the search root; defaults to the domain NC.
- Results stream to stdout (table/JSON via `--output json`) **and** are upserted into the graph, so an ad-hoc query enriches the model like any built-in module.

### 5.5 AD CS vulnerability identification

The `adcs` group enumerates the PKI and flags misconfigured templates/CAs by ESC class (mirrors **Certipy** `find -vulnerable`):

```bash
froot adcs find -d lab.local -u svc_sql -p 'P@ss' --dc-ip 10.10.0.10      # enumerate CAs + templates
froot adcs find --vulnerable                                             # only flag exploitable configs
froot adcs find --vulnerable --esc 1,8                                   # filter to specific ESC classes
```

`--vulnerable` evaluates each template/CA against the known **ESC-class** misconfiguration checks (e.g. ESC1 enrollee-supplied SAN, ESC8 web-enrollment relay exposure, vulnerable CA ACLs) and reports which principals could abuse each. Findings become `Enroll`/abuse edges in the graph so they appear in attack-path queries. *(Identification only — the escalation flows themselves are gated modules under `privesc.adcs` / `cred.adcs`.)*

### 5.6 ACL queries — "what can this account do to that one?"

The `acl` group answers rights questions in both directions over the graph (mirrors PowerView's ACL functions and BloodHound's edges). This directly covers *"the ACLs an account has on another account"*:

```bash
# Outbound: what rights does PRINCIPAL hold over TARGET (or everything)?
froot acl from 'svc_sql' --to 'DBAdmin'          # rights svc_sql has over the DBAdmin account
froot acl from 'svc_sql'                         # every object svc_sql has rights over

# Inbound: who can act on TARGET?
froot acl to 'Domain Admins'                     # every principal with rights over the group

# Interesting rights only (GenericAll, WriteDacl, WriteOwner, ForceChangePassword, AddMember ...)
froot acl from 'svc_sql' --to 'DBAdmin' --rights interesting
```

Output lists each matching ACE as `PRINCIPAL --[right]--> TARGET` (e.g. `svc_sql --[ForceChangePassword]--> DBAdmin`), with the right, inheritance, and whether an abuse module exists for it. `--path` extends this to a full shortest-path query to a chosen target (e.g. `--path --to 'Domain Admins'`), reusing the graph engine.

---

## 6. Implementation Plan

### 6.1 Language & Stack

**Recommendation: Go core + optional Python module SDK.**

| Concern | Choice | Why |
|---------|--------|-----|
| Core engine, protocol stacks | **Go** | Single static binary (cross-compiles to Windows/Linux), strong concurrency for per-host task fan-out, good existing SMB/LDAP/Kerberos library ecosystem, easy to ship to operators. |
| Module SDK | Go (native) + **Python** bindings via gRPC/plugin | Python lets you reuse the enormous Impacket/Certipy ecosystem and lets operators write modules fast. |
| Data model | Embedded graph (bolt-compatible) or Postgres + graph schema | Portability vs. power; abstract behind an interface. |
| Interfaces | Cobra-style CLI first; gRPC API; later a web/TUI console | CLI is the MVP surface; API enables UI + automation. |
| Logging | structured `slog`/zerolog → JSON lines | Clean audit sink. |

*Alternative:* a **C#/.NET** core is worth considering if the team's deepest expertise is Windows internals (native access to Win32/LDAP/Kerberos APIs, and most reference tools — Rubeus, SharpHound, Certipy's concepts — are .NET/Windows-oriented). Trade-off: harder to run the *controller* from Linux/macOS. Pick Go for operator-portability, C# for Windows-API depth.

### 6.2 Development Order (MVP → expansion)

1. **Foundation (MVP core):** module registry + interface, credential/session store, logging/audit bus, scope guard, config/scope-definition loader, CLI skeleton.
2. **Protocol stack v1:** LDAP + SMB + authentication (NTLM + Kerberos primitives). This unblocks most of enumeration.
3. **First vertical slice:** `recon.domain` → `enum.ldap.*` → graph population → simple path query. Proves the full pipeline end-to-end.
4. **Credential access v1:** `access.spray`, `cred.kerberoast`, `access.asrep` (offline crack *handoff*, not an integrated cracker).
5. **Lateral movement v1:** `lateral.exec.*` + pass-the-* via the store.
6. **ACL graph + BloodHound parity:** `enum.acl`, full edge model, shortest-path-to-Tier-0.
7. **High-impact (gated):** `cred.dcsync`, `cred.secretsdump`, AD CS modules, delegation.
8. **Dominance (heavily gated):** ticket forging, persistence — last, behind the strongest controls.
9. **Reporting + console UI.**

### 6.3 Repository Layout (illustrative)

```
froot/
  cmd/froot/              # CLI entrypoint
  internal/engine/        # registry, resolver, scheduler, scope guard
  internal/store/         # credential/session store, loot
  internal/model/         # graph entities, edges, queries
  internal/proto/         # smb/ ldap/ rpc/ kerberos/ winrm/ stacks
  internal/audit/         # logging bus + sinks
  modules/                # one package per module group
  sdk/python/             # python module SDK (gRPC)
  docs/
  DESIGN.md
```

---

## 7. Hardest Technical Challenges

| Challenge | Why it's hard | Proposed approach |
|-----------|---------------|-------------------|
| **Kerberos / DCE-RPC stack correctness** | Many under-documented MS-* protocols; subtle encoding (ASN.1, NDR) and crypto details. | Lean on mature libraries where possible; build a conformance test suite against a lab (GOAD); isolate in `internal/proto` so bugs don't leak into modules. |
| **Cross-platform operator binary** | Windows-native APIs vs. running controller from Linux. | Keep all Windows-host-local actions behind a thin agent/loader; the controller speaks wire protocols only, so it stays OS-agnostic. |
| **Graph accuracy & scale** | Large domains → millions of ACEs; stale data; merge conflicts from multiple collectors. | Incremental, idempotent upserts keyed by object SID/GUID; collection timestamps; dedup on write; batch loads. |
| **Credential/session abstraction (pass-the-*)** | Many auth materials, protocols, and "best credential for target" logic. | Capability-based store API: modules ask for *auth to a target*, store resolves material + builds the session. |
| **Safety without crippling usefulness** | Gates must stop accidents but not every action. | Tiered `impact` + mandatory `dry_run` for state-changing/destructive; scope guard as a hard pre-flight on every network action. |
| **Detection/noise awareness** | Operators need to understand the footprint. | Each module declares expected telemetry (event IDs, artifacts) in metadata → surfaced for OPSEC decisions and for blue-team collaboration. |
| **Offline cracking integration** | Legal/perf reasons not to bundle a cracker. | *Handoff* model: export hashes in Hashcat/John formats + import cracked results; never bundle wordlists/cracking. |

---

## 8. Safety & Scope Controls

These are **mandatory, core-enforced**, not per-module conventions.

### 8.1 Scope Definition (required before any run)
An engagement config must be loaded or the engine refuses to act:
```yaml
engagement:
  id: "ENG-2026-001"
  authorized_by: "<client contact / SOW ref>"
  window: { start: <UTC>, end: <UTC> }      # engine refuses outside window
  operators: ["<named operators>"]
scope:
  allow:
    domains:  ["lab.local"]
    networks: ["10.10.0.0/16"]
    hosts:    ["dc01.lab.local", ...]
  deny:       ["<explicit exclusions — always wins>"]
controls:
  require_confirmation_for: [STATE_CHANGING, DESTRUCTIVE]
  dry_run_default: true
  lockout_guard: { enabled: true, threshold_margin: 2 }
```

### 8.2 Enforcement Rules
- **Allowlist pre-flight:** every outbound action resolves its target against `allow` minus `deny` *before* a packet is sent. No match → hard refuse + audit entry. `deny` always wins.
- **Time-window guard:** actions outside the authorized window are refused.
- **Impact gating:** `STATE_CHANGING` and `DESTRUCTIVE` modules (DCSync, secretsdump, ticket forging, persistence, delegation abuse) require explicit, per-action operator confirmation showing the `dry_run` summary first.
- **Lockout guard:** spraying modules read domain lockout policy and pace/stop with a safety margin to avoid DoS of real accounts.
- **Destructive dry-run default:** such modules describe intended changes before any execution; execution is a separate, confirmed step.
- **No auto-propagation:** the engine never chains into a new host/domain automatically without an operator (or a pre-authorized, scoped auto-plan explicitly enabled).

### 8.3 Audit Logging (engagement-grade)
Append-only, tamper-evident (hash-chained) audit record per action:
`timestamp(UTC) · operator · engagement_id · module_id · attack_id · target · params(redacted) · scope_verdict · impact · result · correlation_id`

Secrets are redacted in the audit sink (hashes/passwords/keys → fingerprints). The audit log is designed to drop straight into the engagement report: timeline, techniques used (ATT&CK), and evidence links to the loot store.

### 8.4 Operator Safety UX
- Confirmations show *target + what changes + reversibility*.
- A global `--scope-check` dry mode validates a whole plan against scope without executing.
- Kill switch: one command halts all scheduled tasks and closes sessions.

---

## 9. Prioritized Roadmap

| Priority | Milestone | Deliverable | Parity reached |
|----------|-----------|-------------|----------------|
| **P0** | Core foundation | Registry, cred/session store, audit bus, scope guard, CLI | — (platform) |
| **P0** | Protocol stack v1 | LDAP + SMB + NTLM/Kerberos auth, tested against GOAD | — |
| **P1** | Enumeration vertical slice | `recon`→`enum.ldap`→graph→path query | partial PowerView / SharpHound |
| **P1** | Credential access v1 | spray, kerberoast, AS-REP (crack handoff) | Rubeus/NetExec subset |
| **P2** | Lateral movement v1 | smb/wmi/winrm exec + pass-the-* | Impacket exec, CME |
| **P2** | ACL graph parity | full edge model + Tier-0 pathing | **BloodHound** parity |
| **P3** | High-impact (gated) | DCSync, secretsdump, AD CS, delegation | Impacket secretsdump, Certipy |
| **P4** | Domain dominance (gated) | ticket forging, persistence, trust abuse | Mimikatz/Rubeus subset |
| **P4** | Reporting & console | ATT&CK timeline report, web/TUI | — |

**Suggested first 4 weeks (MVP):** P0 foundation + protocol stack v1 + the enumeration vertical slice. That single end-to-end path (recon → LDAP enum → graph → "show me a path to Domain Admins") proves every architectural seam — module interface, store, graph, audit, scope guard — before you scale out technique coverage.

---

*End of design document.*
