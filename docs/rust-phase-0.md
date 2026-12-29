# Froot Rust — Phase 0 (Core + Network Scan)

Phase 0 is the first working Rust slice described in
`docs/superpowers/plans/2026-12-29-froot-rust-phase-0.md` (and the plan PDF).
It builds a native Rust workspace with a real, testable shared core, nmap-backed
network scanning, and both full (`froot`) and standalone web (`froot-web`)
binaries.

## What is implemented

| Crate | Purpose |
|---|---|
| `crates/froot-core` | Module contract, registry, engine, findings, audit JSONL log, SQLite graph store, credential store (redacted), text/JSON/markdown output |
| `crates/froot-net` | nmap runner (`nmap -oX -`), XML/NSE parser, host/port/service/script model, `netscan` module, safe HTTP follow probes |
| `crates/froot-cli` | clap command definitions, shared global flags, structured help, `core` and `net` commands |
| `crates/froot` | `froot` binary (full tool; future AD domain plugs in here) |
| `crates/froot-web-cli` | Standalone `froot-web` binary (core + net only; no AD dependency) |
| `crates/froot-testkit` | Shared test fixtures (nmap XML) |

## Build and test

```bash
source "$HOME/.cargo/env"

cargo build --workspace
cargo nextest run --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The binaries are written to:

- `target/debug/froot`
- `target/debug/froot-web`

## Manual test recipe

### 1. Core doctor (works without nmap)

```bash
./target/debug/froot core doctor
./target/debug/froot --format json core doctor
./target/debug/froot-web core doctor --state-dir /tmp/froot-web-state
```

Expected: checks for `registry`, `state_dir`, `audit`, `graph`, and `nmap`.
If nmap is not installed, nmap is reported as a warning, not a failure.

### 2. Core demo (writes audit + graph state)

```bash
./target/debug/froot core demo --state-dir /tmp/froot-demo --format json
ls -l /tmp/froot-demo
cat /tmp/froot-demo/audit.jsonl
```

Expected: one JSON report with `core.demo`, one `demo:core` node, one line in
`audit.jsonl`, and a SQLite database `graph.db`.

Disable state with:

```bash
./target/debug/froot core demo --state-dir /tmp/froot-empty --no-audit --no-graph
ls -A /tmp/froot-empty   # empty
```

### 3. Network scan

Install nmap first if needed (`sudo apt-get install -y nmap`). Then:

```bash
# Dry run works even without nmap and shows the exact nmap command
./target/debug/froot --dry-run netscan 127.0.0.1 -sV -sC -Pn -p 22,80,443

# Real scan (read-only); nmap flags are passed through verbatim
./target/debug/froot netscan 127.0.0.1 -sV -sC -Pn -p 22,80,443

# Probe discovered HTTP/HTTPS services after the scan and show suggestions
./target/debug/froot netscan 127.0.0.1 -sV -sC -Pn --follow

# JSON output to a file
./target/debug/froot --format json --output /tmp/scan.json \
  netscan 127.0.0.1 -p 1-1024
```

Expected: summary with scanned hosts, open ports, NSE results, and notable
findings; output grouped into `PORTS` (ports sorted numerically with NSE
scripts nested under their port), `HOST SCRIPTS`, `Findings` (risky scripts and
services classified by severity), and `Suggestions`. Default output shows a
concise first line per script (use global `--verbose` to expand full multiline
NSE output), while the raw script data stays available in JSON output. The run
adds host/port/service nodes and `has_port` / `runs_service` edges in
`.froot/graph.db` (or the `--state-dir` you pass), plus one audit record in
`audit.jsonl`.

Optional local test target with Docker:

```bash
docker run --rm -d -p 8080:80 --name froot-http nginx
./target/debug/froot netscan 127.0.0.1 -sV -p 8080 --follow
docker rm -f froot-http
```

### 4. Help quality

```bash
./target/debug/froot --help
./target/debug/froot netscan --help
./target/debug/froot core doctor --help
./target/debug/froot-web --help
```

Expected: usage line, examples, safety/impact notes, exit codes, and every
shared option (`--format`, `--output`, `--state-dir`, `--no-audit`,
`--no-graph`, `--dry-run`, `--yes`).

## Notes

- Web recon (`web fingerprint`, `web headers`, `web crawl`, ...) is Phase 1 and
  is intentionally not implemented in this slice.
- The old Python tree is untouched while the AD domain is ported separately.
- Standalone separation check: `cargo tree -p froot-web-cli` contains only
  `froot-core`, `froot-net`, and `froot-cli` — no AD crate.
