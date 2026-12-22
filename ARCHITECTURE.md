# Froot architecture: AD/web domain split

Froot is now a two-domain framework sharing one core: **AD** (yours) and
**web** (YahyaZaghloul's). This document is the map for working on it as a
team of two without stepping on each other's files.

## Domain ownership

- **Web domain (`froot/domains/web/**`):** YahyaZaghloul
  <yahyzaghloul36@gmail.com> is responsible for this domain. Changes to
  `froot/domains/web/**` are owned by YahyaZaghloul; see
  `froot/domains/web/README.md`.

## Why split this way

Both domains need the same engine (scope checking, confirmation gating,
audit logging, the module registry, the attack graph), but nothing else:
an AD identity is NTLM/Kerberos, a web identity is a cookie or bearer
token; `enum.ldap.users` has nothing in common with crawling a web app
except that both are "a READ_ONLY ENUM module." So the split follows the
dependency, not the file count:

- **`froot/core/`, `froot/model/graph.py`, `froot/audit/`, `froot/store/`,
  `froot/cli/common.py`** — shared, domain-agnostic. Neither domain
  package is imported from here, and this layer is never AD- or
  web-specific. This is the only code both of you should expect to touch,
  and changes here affect both domains, so they're worth a quick heads-up
  to the other person.
- **`froot/domains/ad/`** — yours. Auth, LDAP/SMB/RPC/Kerberos clients,
  every AD module, the BloodHound CE export pipeline, AD's CLI groups
  (`enum`/`rpc`/`kerberos`/`exec`/`ldap`/`adcs`) plus the `client` group
  (`smb`/`ftp`/`rpcclient`/`mssql`) and top-level `winrm`/`psexec`
  interactive shells.
  (`rpc`/`kerberos`/`exec` are display names only — still built from the
  shared core `Phase.ACCESS`/`Phase.CREDACCESS`/`Phase.LATERAL` enums, see
  `domains/ad/README.md`.)
- **`froot/domains/web/`** — YahyaZaghloul's
  (<yahyzaghloul36@gmail.com>), responsible for the web domain. Its own
  auth type, its own HTTP client, its own modules, its own
  `froot web <phase> <action>` CLI surface. See
  `froot/domains/web/README.md`.

Neither domain package imports the other. The only place that knows both
exist is the composition root, `froot/cli/main.py` (29 lines: build the
root `cli` group, call `ad_cli.register(cli)` and `web_cli.register(cli)`).
That file is the one place a merge conflict between the two of you is even
possible, and it should almost never need editing — adding a module never
touches it.

## How a module gets from a file to a CLI command

1. You drop a `Module` subclass in `froot/domains/<yours>/modules/<phase>/<name>.py`,
   calling `default_registry.register(YourModule())` at import time
   (copy an existing module, or `froot/domains/web/modules/TEMPLATE.py.example`).
2. `core/registry.py`'s `discover()` walks that domain's `modules` package
   and imports every file in it — that's what triggers step 1's
   registration. `froot/cli/common.py::build_state()` calls `discover()`
   once per domain, using the `MODULE_PACKAGE` constant each domain's
   `cli/__init__.py` exports.
3. Each domain's `cli/commands.py::register(cli)` asks the shared registry
   for every module in its own phases and builds a Click command from its
   metadata (`Module.help_text()`, `Module.options`) — so the `--help` text
   and the actual flags can never drift apart.

Because step 3 is per-domain, AD and web can disagree about what "auth"
even means (NTLM flags vs. cookie/bearer flags) without either one's CLI
code knowing the other exists.

## The shared attack graph

`froot/model/graph.py`'s `GraphStore` (`Node`/`Edge`, SQLite-backed) is
intentionally the one piece of domain data both of you write into. A
`kind` is just a string — there's no closed enum forcing every node to be
an AD concept. That means a web module's finding (a leaked credential on
an exposed admin panel, a config file disclosing a service account) can
land on the exact same graph a `collect-bloodhound` run already populated,
which is what would let a future query trace an attack path starting on
the web side and ending in Domain Admin. There's no built-in command for
that yet — `enum ldap.acl` and the `acl from/to` CLI pair that used to do
this purely on the AD side were removed once ACL-path analysis moved to
`collect-bloodhound` + BloodHound CE, and BloodHound CE only understands
AD's own node/edge schema, not this shared graph. A cross-domain path
query would need its own command reading straight off `GraphStore`. If/when
the web domain needs its own node-kind vocabulary, add
`froot/domains/web/model/graph_kinds.py` the way AD keeps `NodeKind`/
`INTERESTING_RIGHTS` — there's no need to touch `model/graph.py` for that.

## Where this lives

You mentioned `~/Repo/Froot` is the real git repo (currently just a
`README.md`) and this directory (`~/Grad-Project/Froot`) is where you're
actually building and testing. Once you're happy with this layout, the
natural next step is to push this tree to `~/Repo/Froot` and work from
there as two branches/PRs against `main` — the domain split is what makes
that safe: your branch touches `froot/domains/ad/**` (plus maybe
`core/**`/`ARCHITECTURE.md` if you change something shared), Yahya's
touches `froot/domains/web/**`, and reviews stay small because neither of
you is reading through the other's protocol code to approve a PR.

## Quick reference

| Path | Owner | Notes |
|---|---|---|
| `froot/core/` | shared | `Module`, `Engine`, `ModuleRegistry`, `ScopeGuard` — domain-agnostic |
| `froot/model/graph.py` | shared | attack graph both domains write into |
| `froot/audit/`, `froot/store/` | shared | audit log, credential store (now has web-friendly `CredKind`s too) |
| `froot/cli/common.py` | shared | `CliState`, `build_state`, engine/scope helpers used by both domains' CLI wiring |
| `froot/cli/main.py` | shared (thin) | composition root only — rarely needs edits |
| `froot/domains/ad/` | you | see `froot/domains/ad/README.md` |
| `froot/domains/web/` | YahyaZaghloul <yahyzaghloul36@gmail.com> | responsible for the web domain; see `froot/domains/web/README.md` |
