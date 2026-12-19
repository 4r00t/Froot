# Web domain — task list

Everything here lives under `froot/domains/web/` (see `README.md` in this
folder for the layout and the module-authoring contract) and never touches
`froot/domains/ad/**` or `froot/cli/main.py`. Repo: https://github.com/4r00t/Froot

Domain owner: **YahyaZaghloul** <yahyzaghloul36@gmail.com> is responsible
for the web domain.

Start with **0**, then pick phases in roughly the order listed — each one
builds on the last, but recon/enum modules (3) can start as soon as (1) and
(2) are usable, in parallel with someone polishing (1)/(2) further.

## 0. Get oriented (do this first)
- [x] Clone the repo, create a venv, `pip install -e .`, run `pytest -q` —
      should show all tests passing (`208 passed` at the time of writing).
- [x] Run `froot web --help` and `froot web status` to see the current
      (empty) skeleton.
- [x] Read `froot/domains/web/README.md` and skim
      `froot/domains/ad/modules/enum/ldap_users.py` as a worked example of
      the Module contract — it's the AD version of what you're about to
      write for web.
- [x] Read `ARCHITECTURE.md` at the repo root once, for the why.

## 1. Finish `HttpClient` (`froot/domains/web/proto/http_client.py`)
Right now it's a minimal connect/request/close skeleton. Needs:
- [x] Redirect policy (follow vs. not, configurable per-request — some
      checks care about the redirect target itself)
- [x] TLS verify toggle already exists (`verify_tls`) — wire a CLI flag
      for it (self-signed certs are the norm on lab targets)
- [x] Optional upstream proxy (so findings can be replayed/inspected in
      Burp or mitmproxy — just `requests`' `proxies=` kwarg, surfaced as a
      `--proxy` flag)
- [x] Sane timeout + retry/backoff on connection errors (don't let one
      slow target hang a whole `all` sweep)
- [x] Tests in `tests/test_web_http_client.py` — mock `requests` the same
      way `tests/test_ldap_client.py` mocks `ldap3`.

## 2. Decide the web graph vocabulary
`froot/model/graph.py`'s `Node`/`Edge` are generic — `kind` is just a
string. AD keeps its vocabulary (`NodeKind`, `INTERESTING_RIGHTS`) in that
same file; you should **not** edit that file. Instead:
- [x] Add `froot/domains/web/model/graph_kinds.py` with your own
      constants — `WebNodeKind` (`WebApp`, `Endpoint`, `Parameter`,
      `Technology`, `Vulnerability`) and the node-id helpers in
      `model/nodes.py`. Keep it small; add kinds as modules need them,
      don't pre-design the whole taxonomy up front.
- [x] Decide what edge kinds matter (`Serves`, `Exposes`, `UsesTech`,
      `VulnerableTo`, ...) — documented next to the `WebEdgeKind` constants
      in `graph_kinds.py`, the way `INTERESTING_RIGHTS` documents AD's.

## 3. First modules (`froot/domains/web/modules/`)
Copy `modules/TEMPLATE.py.example` for each. All `READ_ONLY` to start —
`STATE_CHANGING`/`DESTRUCTIVE` modules need a real `dry_run()` override or
the registry refuses to load them (see `core/registry.py::_validate`).

- [x] `web.recon.fingerprint` (phase=RECON) — hit the base URL, read
      response headers (`Server`, `X-Powered-By`, cookies' flags),
      identify framework/server from headers + common static-asset paths.
      Write a `WebApp`/`Technology` node+edge per finding.
- [x] `web.enum.headers` (phase=ENUM) — flag missing security headers
      (`Content-Security-Policy`, `Strict-Transport-Security`,
      `X-Frame-Options`, etc.) as `Finding`s with a severity.
- [x] `web.enum.endpoints` (phase=ENUM) — given a wordlist (ship a small
      default one, allow `--wordlist` override), probe common
      paths/endpoints, record which respond and with what status. Write
      `Endpoint` nodes linked to the `WebApp` node.
- [x] `web.enum.directories` (phase=ENUM) — same idea for
      directories/listing exposure specifically (distinct from generic
      endpoint probing above — flag open directory listings as a
      `Finding` with higher severity).

Each gets its own `tests/test_web_*.py` (`test_web_fingerprint.py`,
`test_web_headers.py`, `test_web_endpoints.py`, `test_web_directories.py`),
mocking `HttpClient` the way `tests/test_ldap_acl.py` mocks `LdapClient` —
don't hit real HTTP in tests.

## 4. Second wave (once (3) is solid)
- [x] `web.access.login-bruteforce` (phase=ACCESS, **STATE_CHANGING** —
      write a real `dry_run()` that reports what it *would* try without
      sending requests) — credential spraying against a login form/
      endpoint, with lockout-awareness (see how AD's `lockout_guard`
      config concept works in `core/scope.py`'s `EngagementConfig` —
      mirror that caution here, logins can lock accounts too).
- [x] `web.cred.default-creds` (phase=CREDACCESS) — check common
      default credential pairs against detected tech (e.g. admin panels
      for known CMSes/frameworks fingerprinted in step 3).
- [x] Decide whether basic vuln checks (reflected XSS probe, obvious SQLi
      error-based detection) belong in Phase 0 scope or are a later
      milestone — **deferred**: these probes (reflected XSS, error-based
      SQLi) are explicitly out of Phase 0 scope and not implemented. They
      are the ones most likely to cross into "DESTRUCTIVE enough to need
      real care," so scope them with the team as a later milestone before
      writing any.

## 5. CLI polish
- [x] A raw-request utility group, the web equivalent of AD's `ldap query`
      (see `froot/domains/ad/cli/commands.py`'s `ldap`/`acl`/`adcs` groups
      for the pattern) — implemented as `froot web http request METHOD URL`
      for ad-hoc probing without writing a module, plus phase `all` sweeps
      (`froot web <phase> all BASE_URL`).
- [x] Once `graph_kinds.py` exists (step 2), decide if web needs its own
      `froot web graph ...` query commands, or if AD's existing
      `froot acl from/to --path` already covers "path from this node to
      that node" well enough since it's graph-generic, not AD-specific —
      **decision**: no separate web graph CLI; the existing graph-generic
      `froot acl from ... --to ... --path` command covers web path queries.
      Note `--rights interesting` only filters AD's `INTERESTING_RIGHTS`;
      use the default `--rights all` for web edge kinds.

## Known gap already found and fixed for you
`core/scope.py`'s `ScopeGuard` used to match targets as bare hostnames
only — a web module passing a full URL (`https://app.lab.local/`) as its
target would never match an engagement YAML's `allow: hosts: [app.lab.local]`
entry. Fixed in commit `d650ace` (`ScopeList.matches()` now extracts the
host from a URL before comparing) — you don't need to redo this, just know
it's there if scope checks ever look wrong.
