# Phase 1 — Native Web Recon and Discovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add native Rust web reconnaissance and discovery commands to both `froot` and `froot-web`.

**Architecture:** New `froot-web` library crate with a reusable HTTP client (auth, headers, proxy, TLS, redirects, retries, rate limit), analysis helpers (fingerprinting, security headers, TLS inspection, HTML link/form extraction), and `Module` implementations registered through `froot-core`'s engine so every command gets audit records and graph persistence. Milestone 1 covers the client and read-only inspection/crawl commands; milestone 2 adds wordlist-driven discovery, parameter discovery, fuzzing, and the aggregate `web scan` sweep.

**Tech Stack:** Rust workspace, `reqwest` 0.12 + rustls, `url`, `regex`, `rustls`/`tokio-rustls`, `x509-parser`, `serde`/`serde_json`, existing `froot-core` engine/module contract and `clap` CLI.

**Spec:** `docs/FROOT_BRAIN.md` (Phase 1 roadmap) and `docs/superpowers/plans/2026-12-29-froot-rust-implementation-plan.pdf` (Phase 1 scope); executed as Milestone 1 then Milestone 2 per user decision.

## Global Constraints

- Native Rust only; no Python bridge or external web tools.
- Work on branch `web`; commits authored by `YahyaZaghloul <yahyazaghloul36@gmail.com>`.
- Do not modify the Python tree; do not add `-e/--engagement`.
- `froot-web` must remain free of any AD dependency (`cargo tree -p froot-web-cli`).
- All Phase 1 modules are `READ_ONLY`, support `--dry-run`, rate limiting, scope exclusions, and write audit/graph state through the engine.
- Test-first development; gate: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`.

## Review Focus

- Targets with non-HTTP schemes or malformed URLs: return a clear error, never panic.
- Redirect loops/limits: capped redirects and final URL recorded, no infinite loops.
- Soft-404 pages: content discovery must not report every path on a catch-all 200 server.
- Self-signed/expired/hostname-mismatched certificates: TLS review reports findings instead of failing the handshake.
- Auth options (`--cookie`, `--bearer-token`, `--api-key`, custom `--header`) must actually reach every request path (single fetch, crawl, discover, params, fuzz).
- Concurrency/rate limits: fuzzer/discover never exceed configured thread/rate bounds; `--dry-run` sends zero network traffic.
- Clean nginx: header/fingerprint checks must not fabricate findings beyond real observed missing headers/info disclosure.

---

### Milestone 1 — Web HTTP core + inspection/crawl commands

**Files (create):** `crates/froot-web/Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/client.rs`, `src/analysis.rs`, `src/fingerprint.rs`, `src/headers.rs`, `src/crawl.rs`, `src/tls.rs`, `src/module.rs`, `tests/web.rs`
**Files (modify):** `Cargo.toml`, `crates/froot-cli/Cargo.toml`, `src/commands.rs`, `src/web_cmd.rs` (new), `src/lib.rs`, `crates/froot-web-cli/tests/standalone.rs` (web smoke), `crates/froot/tests/cli.rs` (web smoke).

- [ ] Add `froot-web` crate and HTTP client with auth headers, redirect/retry/timeout/proxy/insecure/rate options.
- [ ] Tests: mock HTTP server asserts bearer/cookie/api-key/custom headers; redirect following; rate/retry; URL validation error.
- [ ] Implement fingerprint + headers analysis and modules (`web.fingerprint`, `web.headers`) with findings, graph nodes, sections, JSON data.
- [ ] Implement TLS inspection (`web.tls`) using rustls + x509-parser for protocol/cipher/cert subject/issuer/validity/SAN/hostname findings.
- [ ] Implement crawler (`web.crawl`) with same-host link/form extraction, max pages/depth, exclusions.
- [ ] Wire CLI `web fingerprint|headers|tls|crawl` into both binaries; dry-run tests; update help.
- [ ] Run full tests/clippy/fmt; commit Milestone 1.

### Milestone 2 — Discovery, params, fuzzer, safe sweep

**Files (create):** `src/discover.rs`, `src/params.rs`, `src/fuzz.rs`, `src/scan.rs`; extend `src/module.rs`, `src/lib.rs`, CLI args/help, tests.

- [ ] Content discovery (`web.discover`): wordlist + built-in default, soft-404 baseline suppression, status/size/title results, sensitive-path findings, concurrency/rate/exclusions.
- [ ] Parameter discovery (`web.params`): built-in/common names + wordlist, benign probe values, baseline comparison (status/length/reflection/headers/cookies).
- [ ] Fuzzer (`web.fuzz`): FUZZ substitution in URL/body/headers, method/body/content-type, filter status/size, thread/rate limits, JSON results/sections.
- [ ] Safe sweep (`web.scan`): combine fingerprint, headers, TLS (https), crawl, and default content discovery with deduped findings/nodes; no fuzzing/injection.
- [ ] CLI tests with local mock server for `discover`, `params`, `fuzz`, `scan`; dry-run no-traffic tests; help checks.
- [ ] Run full tests/clippy/fmt; update `docs/FROOT_BRAIN.md`; commit Milestone 2.

---

## Planned Interfaces

- `WebConfig`, `WebClient::new(config) -> Result<WebClient, WebError>`, `WebClient::send(method, url, body) -> Result<HttpResponse, WebError>`, `WebClient::get(url)`.
- `HttpResponse { url, status, headers: Vec<(String,String)>, body: String, truncated: bool }` with `header(name)`, `header_all(name)`, `location()`, `content_type()`, `title()`.
- `FingerprintReport`, `analyze_headers(&HttpResponse, tls: bool)`, `TlsReport`, `CrawlReport`.
- Modules: `WebFingerprintModule`, `WebHeadersModule`, `WebTlsModule`, `WebCrawlModule`, `WebDiscoverModule`, `WebParamsModule`, `WebFuzzModule`, `WebScanModule`, each `new(config)` and implementing `froot_core::Module`.
