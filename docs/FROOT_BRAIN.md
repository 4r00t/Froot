# Froot Brain

Single shared brain for the **Froot Rust project** (web domain). Every session
must read this file first and update it before finishing.

---

## Project goal

Build Froot as a native Rust security toolkit focused on the web domain, with:

- A shared core (module contract, registry, engine, findings, audit log,
  SQLite graph, credential store, text/JSON/Markdown output)
- A network scanning module (`netscan`) backed by nmap
- A standalone `froot-web` binary with no AD dependency
- Later phases adding native Rust web reconnaissance and testing modules

Authorized testing only. Never scan random public targets; use owned or
explicitly authorized lab machines.

---

## Hard constraints

- **Native Rust only** for this rewrite.
- Work on branch **`web`**; push to **`origin/web`**.
- Commit author must be `YahyaZaghloul <yahyazaghloul36@gmail.com>`.
- Do **not** modify the Python tree; it belongs to the colleague's AD port.
- Do **not** add `-e/--engagement` YAML. Commands run directly on targets.
- Nmap is the only external tool for Phase 0; web checks are native Rust.
- `froot-web` must have **no AD dependency** (`cargo tree -p froot-web-cli`).
- Command in this rewrite is **`froot netscan`** (not `net scan`).
- Nmap flags are passed through verbatim (`-sV`, `-sC`, `-Pn`, `-p`,
  `--script`, `-A`, etc.); Froot adds `-oX -` and `-- <TARGET>`.
- Nmap output flags (`-oX`, `-oN`, `-oG`, `-oA`, `-oS`) and `--` are rejected.
- Safety: `READ_ONLY` runs freely; `STATE_CHANGING` / `DESTRUCTIVE` require
  `--yes` or `--dry-run`.
- State writes to `.froot/` by default, overridable with `--state-dir`,
  disabled with `--no-audit` / `--no-graph`.
- Use test-first development for behavior changes.

---

## Repository and branches

| Branch | Purpose |
|---|---|
| `main` | Colleague's Python/AD side (tracks `origin/main`) |
| `web` | Current Rust web rewrite (tracks `origin/web`) |
| `web-archive` | Snapshot of the old Python web domain before the rewrite |

Working directory in the dev environment:
`/home/yahyazaghloul/MyPc/Code/GradProject/Froot`

Source Cargo before running Rust commands:

```bash
source "$HOME/.cargo/env"
```

---

## Workspace crates

| Crate | Purpose |
|---|---|
| `crates/froot-core` | Module contract, registry, engine, findings, audit JSONL log, SQLite graph, credential store, text/JSON/Markdown output |
| `crates/froot-net` | nmap runner (`nmap -oX -`), XML/NSE parser, host/port/service/script model, `netscan` module, safe HTTP `--follow` probes, NSE analysis |
| `crates/froot-cli` | clap command definitions, global flags, structured help, `core` and `netscan` commands, trailing Froot option extraction |
| `crates/froot` | Full `froot` binary; future AD domain plugs in here |
| `crates/froot-web-cli` | Standalone `froot-web` binary (core + net only; no AD dependency) |
| `crates/froot-testkit` | Shared test fixtures (nmap XML) |

---

## Current state

- **Current phase:** Phase 1 web reconnaissance complete (two milestones);
  Phase 2 server-side injection not started.
- **Branch:** `web`
- **Latest Phase 1 feature commit:** `8498902 feat(web): add discovery, params, fuzzer, and safe scan sweep`
- **Working tree:** expected clean after the brain docs are committed.
- **Next task:** plan and implement Phase 2 server-side injection only after
  explicit user confirmation.

### Next-session start prompt

Use something like:

> Read `AGENTS.md` and `docs/FROOT_BRAIN.md`, verify the current branch and
> test status on `web`, and then plan Phase 2 server-side injection
> (SQLi, command injection, LFI/path traversal, SSRF, etc.) test-first in
> native Rust without touching the Python tree or adding `-e/--engagement`.

---

## Completed

### Phase 0 — Core + nmap-backed `netscan`

Commits on `web`:

- `d3480e9` core workspace, model, audit, graph, credentials
- `c0ad9b6` module contract, registry, engine, output
- `9ac9467` nmap wrapper, XML parser, initial net module
- `70fad87` `core` and `netscan` commands, `froot` and `froot-web` binaries
- `548af12` formatting, docs, Phase 0 verification
- `3e75270` nmap passthrough flags, NSE script parsing, `--follow` web probes
- `fbf56eb` grouped NSE output under ports, generic severity findings, fixed counts/suggestions
- `6f2b05f` host-script location formatting, rerun hint preserves original flags

Implemented behavior:

- Rust workspace with real shared core and tests.
- `netscan <TARGET> [NMAP_ARGS]...` with verbatim nmap flag pass-through.
- Trailing Froot flags (`--follow`, `--timeout`, `--nmap-path`, globals) are
  extracted from trailing args by `apply_trailing_froot_options`.
- nmap XML + NSE script parsing for ports and `<hostscript>`.
- `--follow` performs safe root HTTP GET probes on discovered HTTP/HTTPS
  services using `reqwest` 0.12 + rustls, no redirects, 15s probe timeout cap,
  64 KiB body cap; records status/server/content-type/title/location and adds
  `web:<url>` nodes and `exposes_web` edges.
- Grouped text/Markdown output: `PORTS` (ports sorted numerically with scripts
  nested), `HOST SCRIPTS`, sorted `Findings`, `Suggestions`.
- Concise default script summaries (`(+N more lines)`); global `--verbose`
  expands full multiline NSE output; raw script data stays in JSON.
- Structured report sections/lines (`ReportSection`, `ReportLine`) in core.
- Conservative severity classification: anonymous FTP, SSLv2 supported, SMB
  signing disabled/not required, exposed bind/root shells, Telnet, and NSE
  `VULNERABLE` results; negated results (`NOT VULNERABLE`, `SSLv2 not
  supported`, `message_signing: required`) do not raise findings.
- Summary counts hosts/open ports/NSE results/findings after follow probes.
- `--follow` suggestions review probed HTTP services instead of telling the
  user to rerun `--follow`; pre-follow suggestion preserves original nmap flags.

### Phase 1 — Native Rust web recon and discovery

Commits on `web`:

- `258a973` `froot-web` crate, HTTP/auth/transport core, fingerprint, headers,
  TLS inspection, crawl, and CLI `web` wiring (Milestone 1)
- `8498902` discover, params, fuzz, safe `web scan` sweep, CLI wiring, and
  `docs/rust-phase-1.md` (Milestone 2)

Implemented behavior:

- New `crates/froot-web` library crate: reusable `WebClient` with cookies,
  bearer/API-key auth, custom headers, proxy, insecure TLS, redirect limit,
  timeout, retries, rate limit, threads, and host/path exclusions.
- Commands available on both `froot` and `froot-web`: `web fingerprint`,
  `web headers`, `web tls`, `web crawl`, `web discover`, `web params`,
  `web fuzz`, and `web scan` (all `READ_ONLY`, audit/graph via engine).
- Fingerprint detects server/language/framework/CMS/JS libraries from headers,
  cookies, meta generator, and HTML assets.
- Header audit checks CSP, HSTS (HTTPS), X-Frame-Options/frame-ancestors,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS wildcard
  with credentials, disclosure headers, and cookie flags.
- TLS review uses rustls + x509-parser for protocol/cipher/ALPN and certificate
  subject/issuer/validity/SAN/hostname/self-signed/expiry findings.
- Crawler stays same-host, skips static asset extensions and exclusions,
  extracts forms/scripts, and flags password forms over HTTP.
- Discovery uses a built-in path list or `-w`, suppresses soft-404 baseline
  matches, and raises findings for sensitive exposed paths.
- Params uses benign probe values and baseline comparison (status, length,
  reflection, redirects, cookies); fuzzer substitutes `FUZZ` in URL/body/headers
  with status/size filters and bounded concurrency.
- `web scan` composes fingerprint, headers, TLS (HTTPS), crawl, and discovery
  with deduplicated findings/nodes/edges.
- Tests: 12 `froot-web` integration tests using a local mock HTTP server,
  14 CLI tests in `froot`, and standalone `froot-web` web dry-run coverage.
- Manual smoke: local Python HTTP lab `web scan` and local self-signed
  OpenSSL HTTPS lab `web tls` both produced expected sections/findings.

### Phase 0 verification at `6f2b05f`

```bash
source "$HOME/.cargo/env"
cargo test --workspace          # all pass (16 froot-net integration tests)
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Manual lab verification: scanned local Metasploitable 2
(`192.168.168.130`) with `froot netscan 192.168.168.130 -sV -sC`; grouped
output, findings, and suggestions worked, with two issues found and fixed in
`6f2b05f`.

---

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| Phase 0 | Rust core, `netscan`, nmap passthrough/NSE output, `--follow`, `froot-web` separation | Done |
| Phase 1 | Web reconnaissance: `web fingerprint`, `web headers`, `web tls`, `web crawl`, `web discover`, `web params`, `web fuzz`, `web scan` in native Rust | Done |
| Later | Web testing modules, deeper graph integration, reporting/export | Placeholder |

Phase 0 details and manual recipe: `docs/rust-phase-0.md`.
Phase 1 details, manual recipe, and practice targets: `docs/rust-phase-1.md`.

---

## Decisions

- Workspace crates are `froot-core`, `froot-net`, `froot-cli`, `froot`,
  `froot-web-cli`, `froot-testkit`.
- Module id is `netscan` (replacing old `net.scan`); CLI has top-level
  `netscan <TARGET> [NMAP_ARGS]...`, no `net` subcommand.
- Since clap captures trailing args after `TARGET`, Froot flags are extracted
  from trailing args so nmap passthrough and Froot flags work anywhere.
- NSE `<script>` elements are parsed on ports and `<hostscript>`.
- Nmap output flags are rejected because Froot owns XML capture and state.
- `--follow` is opt-in and uses safe root GET probes only, never redirects.
- Benign NSE output is informational report content, not a security finding;
  only known risky signals become findings with severity.
- Host-script finding locations use the host address alone; port-script
  locations use `host:port/protocol`.
- Default output stays concise; `--verbose` expands full NSE text; JSON keeps
  raw script output for tooling.

---

## Deferred minor items

Known small improvements not blocking Phase 0:

- Group `--help` blocks could be further polished.
- `froot-web --help` copy can be tightened.
- `--verbose` is a no-op for non-netscan commands so far.
- Credential `Serialize` may expose secret fields; only `Debug` is redacted.
- Audit/graph failure ordering could be improved.
- Dry-run creates the graph DB directory/file in some paths.
- Parser robustness could be expanded for unusual nmap XML.
- Timeout kill behavior could be strengthened.
- Ledger/test-count lines in older docs may drift.

---

## Session log

Append newest entries at the bottom (or top, consistently). Include changes,
commits, verification, and next step.

### 2026-12-29 — Phase 0 build and lab testing complete

- Built Rust workspace, core modules, nmap parser/runner, CLI, and binaries.
- Added `netscan` nmap flag passthrough, NSE parsing, findings/suggestions,
  and `--follow` HTTP probes.
- Redesigned netscan output to group by port/host scripts and classify risky
  NSE output conservatively.
- Fixed host-script location duplication and preserved original nmap flags in
  pre-follow rerun suggestions.
- Commits through `6f2b05f`; tests/clippy/fmt clean; tested against local
  Metasploitable 2.
- Next: Phase 1 web recon, pending explicit user confirmation.

### 2026-12-29 — Shared brain docs added

- Added `AGENTS.md` as auto-loaded entry point and `docs/FROOT_BRAIN.md` as
  the single shared project brain for the Froot Rust rewrite.
- Next: Phase 1 web recon, pending explicit user confirmation.

### 2026-12-29 — Phase 1 web recon implemented (two milestones)

- Added `froot-web` crate and HTTP/auth/transport client; implemented
  fingerprint, headers, TLS, and crawl commands; wired into `froot` and
  `froot-web`; committed as `258a973`.
- Added discover, params, fuzz, and safe `web scan` sweep; added docs and
  practice target list in `docs/rust-phase-1.md`; committed as `8498902`.
- Verification: `cargo test --workspace` (all pass: 12 froot-web, 14 froot CLI,
  3 standalone, plus existing core/net tests), clippy `-D warnings`, fmt check,
  and `cargo tree -p froot-web-cli` has no AD crate. Manual local HTTP/HTTPS
  smoke tests passed.
- Next: Phase 2 server-side injection, pending explicit user confirmation.
