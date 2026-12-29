# Froot Rust — Phase 0 (Foundation + Network Scan) Implementation Plan

> **For the executing session:** execute task by task, TDD, commit per task.
> This is the first build phase from `2026-12-29-froot-rust-implementation-plan.pdf`.

**Goal:** Native Rust workspace with a real, testable `froot-core`, nmap-backed
`froot-net`, shared `froot-cli`, and both `froot` and standalone `froot-web`
binaries exposing `core doctor`, `core demo`, and `net scan`.

**Architecture:** Workspace layout per the approved plan. `froot-net` and
`froot-web` depend only on `froot-core`; `froot-cli` is the composition root
library; `froot` and `froot-web` are thin binaries.

**Tech stack:** Rust 1.101, clap 4, tokio, serde/serde_json, rusqlite (bundled
SQLite), thiserror, anyhow (CLI edge), roxmltree, tempfile, assert_cmd.

**Global constraints:**
- No engagement YAML requirement. Commands run directly on the target.
- Default state dir `.froot/`; override with `--state-dir`; disable with
  `--no-audit` / `--no-graph`.
- Every module run through the engine writes exactly one audit record unless
  `--no-audit`; graph writes unless `--no-graph`.
- `STATE_CHANGING` / `DESTRUCTIVE` modules require `--yes`, or `--dry-run`.
- No `.unwrap()`/`.expect()` on user input, network, or file content outside tests.
- Web checks are native Rust; nmap is the only external tool in this phase.
- No web domain modules yet (Phase 1).

## Task 1: Workspace + froot-core data model and state

**Files:**
- Create root `Cargo.toml` workspace with members `crates/froot-core`,
  `crates/froot-net`, `crates/froot-cli`, `crates/froot`, `crates/froot-web-cli`,
  `crates/froot-testkit`.
- Create `crates/froot-core/Cargo.toml`, `src/lib.rs`, `src/error.rs`,
  `src/model.rs`, `src/audit.rs`, `src/graph.rs`, `src/credentials.rs`.
- Create `crates/froot-testkit/Cargo.toml`, `src/lib.rs` with nmap XML fixtures.
- Tests in `crates/froot-core/tests/state.rs` (write first, watch fail).

**Interfaces:**
- `CoreError` enum (`Io`, `Sqlite`, `Json`, `State`, `ModuleNotFound`,
  `ConfirmationRequired`, `Execution`).
- `Node { id, kind, label, properties: serde_json::Value }`,
  `Edge { from, to, kind, properties }` serde structs.
- `AuditRecord { timestamp_ms, module_id, target, impact, dry_run, status, summary, findings }`,
  `AuditBus::new(Option<PathBuf>)`, `write(&AuditRecord)`.
- `GraphStore::open(&Path)`, `open_in_memory()`, `upsert_node`, `upsert_edge`,
  `nodes()`, `edges()`, `node(id)`, `counts() -> (usize, usize)`.
- `CredentialStore` + `Credential` + `CredKind`; redacted `Debug`.

**Steps:**
1. Write failing tests in `tests/state.rs` covering audit JSONL append, graph
   upsert/query/counts, credential secret redaction.
2. Run `cargo test -p froot-core --test state` → Expected: fails to compile
   (types missing).
3. Implement error/model/audit/graph/credentials.
4. Run `cargo test -p froot-core --test state` → Expected: all pass.
5. Commit.

## Task 2: froot-core module contract, registry, engine, output

**Files:**
- Create `crates/froot-core/src/module.rs`, `registry.rs`, `engine.rs`, `output.rs`.
- Tests in `crates/froot-core/tests/engine.rs` (write first, watch fail).

**Interfaces:**
- `Phase`, `Impact` enums; `ModuleMeta`, `OptionSpec`, `Severity`, `Finding`,
  `ModuleResult` (summary, findings, nodes, edges, data), `ModuleContext`
  (target, dry_run, state_dir, verbose), `Module` async trait (`meta`, `run`,
  `dry_run`).
- `ModuleRegistry` (`new`, `register`, `get`, `list`).
- `EngineConfig { state_dir, no_audit, no_graph, assume_yes, dry_run, verbose }`,
  `Engine::new(config)`, `register`, `run(module_id, target) -> RunReport`.
- Engine behavior: read-only runs; `dry_run` calls `dry_run`; state-changing
  without `--yes` returns `ConfirmationRequired`; writes audit + graph nodes/edges.
- `OutputFormat` (`Text`, `Json`, `Markdown`) with `FromStr`, `render_report`.

**Steps:**
1. Write failing tests in `tests/engine.rs`:
   - registry lists registered module;
   - read-only engine run returns findings and persists graph + audit;
   - dry-run calls `dry_run` only (run counter stays 0);
   - state-changing without `--yes` refused, with `--yes` runs;
   - `no_audit`/`no_graph` create no files;
   - render JSON parses and text/markdown contain summary.
2. Run `cargo test -p froot-core --test engine` → Expected: fails to compile.
3. Implement; run `cargo test -p froot-core` → Expected: all pass.
4. Commit.

## Task 3: froot-net nmap wrapper, XML parser, net.scan module

**Files:**
- Create `crates/froot-net/Cargo.toml`, `src/lib.rs`, `src/model.rs`,
  `src/parser.rs`, `src/runner.rs`, `src/module.rs`.
- Tests in `crates/froot-net/tests/net.rs` (write first, watch fail).

**Interfaces:**
- `ScanResult { hosts: Vec<Host> }`, `Host { address, hostnames, ports }`,
  `Port { protocol, port: u16, state, service: Option<Service> }`,
  `Service { name, product, version, extrainfo }`.
- `NmapOptions { target, ports: Option<String>, service_detection: bool,
  timeout_secs: u64, nmap_path: Option<PathBuf> }`.
- `build_args(&NmapOptions) -> Vec<String>`;
  `parse_nmap_xml(&str) -> Result<ScanResult, NetError>`;
  `run_nmap(&NmapOptions) -> Result<ScanResult, NetError>` (tokio process +
  timeout; missing binary error mentions installing nmap / `--nmap-path`).
- `NetScanModule` implements `froot_core::Module` id `net.scan`, phase recon,
  read-only; converts result into host/port/service nodes and edges; dry-run
  returns the nmap command without executing.

**Steps:**
1. Write failing tests in `tests/net.rs`: fixture XML parse; attrs/ports;
   invalid XML error; build_args; fake nmap script produces parsed result;
   missing binary error; timeout error; module dry-run does not invoke script;
   module run builds nodes/edges.
2. Run `cargo test -p froot-net` → Expected: fails to compile.
3. Implement; run `cargo test -p froot-net` → Expected: all pass.
4. Commit.

## Task 4: froot-cli shared options, core and net commands, both binaries

**Files:**
- Create `crates/froot-cli/Cargo.toml`, `src/lib.rs`, `src/opts.rs`,
  `src/commands.rs`, `src/core_cmd.rs`, `src/net_cmd.rs`.
- Create `crates/froot/Cargo.toml`, `src/main.rs`.
- Create `crates/froot-web-cli/Cargo.toml`, `src/main.rs` (binary name `froot-web`).
- Integration tests `crates/froot/tests/cli.rs` and
  `crates/froot-web-cli/tests/standalone.rs` (write first, watch fail).

**Interfaces / CLI:**
- Global flags anywhere: `--format text|json|markdown`, `--output FILE`,
  `--state-dir DIR`, `--verbose`, `--no-color`, `--no-audit`, `--no-graph`,
  `--dry-run`, `--yes`.
- `froot core doctor`, `froot core demo`.
- `froot net scan <TARGET> [--ports LIST] [--service] [--timeout SECS]
  [--nmap-path PATH]`.
- Structured `--help` with examples + safety + exit codes for net scan and core.
- `core doctor` checks state dir writable, audit write, graph open/counts,
  registry, nmap availability (warn, not fail, when missing).
- `core demo` runs a built-in read-only demo module through the engine.
- `froot-web` exposes same Phase 0 commands (core + net), no AD dependency.

**Steps:**
1. Write failing CLI tests: `core doctor` success; `core demo` writes files and
   JSON output; `net scan` with fake nmap; `--no-audit --no-graph` leaves no
   state files; `--dry-run net scan` does not call fake nmap; `froot-web core
   doctor`; `--help` contains usage/examples/safety.
2. Run `cargo test -p froot -p froot-web-cli` → Expected: fails.
3. Implement CLI and binaries; run full suite.
4. Commit.

## Task 5: Final verification + docs

- Add `RUST.md` or note in docs with build/test commands and manual test recipe
  (nmap install note, fake/real examples).
- Run `cargo nextest run`, `cargo clippy --all-targets -- -D warnings`,
  `cargo fmt --check`, `cargo tree -p froot-web-cli` (confirm no AD crate).
- Commit.

## Open item
- Standalone `froot-web` includes `net scan` per plan proposal.
