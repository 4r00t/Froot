# Web domain (owned by YahyaZaghloul <yahyzaghloul36@gmail.com>)

Domain owner: **YahyaZaghloul** <yahyzaghloul36@gmail.com> is responsible
for `froot/domains/web/**`.

Everything under this directory is the web-app testing side of Froot. It
shares `froot/core`, `froot/model`, `froot/audit`, `froot/store`, and
`froot/cli/common.py` with the AD domain, but owns its own protocol
client, auth type, modules, and CLI wiring — nothing here is imported by
`froot/domains/ad/*`, and nothing in `froot/domains/ad/*` needs to change
for you to add anything in here.

## Layout

```
froot/domains/web/
  proto/
    auth.py          WebAuthContext — cookie/bearer/API-key/basic auth
    http_client.py   HttpClient — the one place web modules hit the network
  model/
    graph_kinds.py   WebNodeKind/WebEdgeKind web graph vocabulary
    nodes.py         node-id helpers for web graph nodes
    login.py         login-form probing helpers
    wordlist.py      built-in default wordlist helper
  modules/
    recon/           Module subclasses, phase=Phase.RECON
    enum/            Module subclasses, phase=Phase.ENUM
    access/          Module subclasses, phase=Phase.ACCESS
    cred/            Module subclasses, phase=Phase.CREDACCESS
    TEMPLATE.py.example   copy this to start a new module
  cli/
    auth_flags.py    --cookie/--bearer-token/--api-key/--insecure/--proxy click options
    commands.py      wires `froot web <phase> <action>`, phase `all`, and `web http request`
```

## Adding a module

1. Copy `modules/TEMPLATE.py.example` into `modules/<phase>/<name>.py`.
2. Give it an id of the form `"web.<phase>.<name>"` (the `web.` prefix is
   load-bearing — see the comment in `cli/commands.py` for why).
3. Implement `run()` using `froot.domains.web.proto.http_client.HttpClient`
   for all network access, so the audit bus and scope guard see it.
4. That's it — `froot web <phase> --help` picks it up automatically next
   time the CLI runs (`core/registry.py` auto-imports every file under
   `froot.domains.web.modules`), with no change needed in `cli/main.py`.

## What you get for free from core

- `core.module.Module`/`ModuleContext`/`Phase`/`Impact`/`Finding` — the
  same contract AD modules use. `Impact.READ_ONLY` modules get a free
  `dry_run()`; `STATE_CHANGING`/`DESTRUCTIVE` ones must write a real one.
- `core.engine.Engine` — scope-checks every target, gates
  destructive actions behind confirmation, writes one audit record per
  (module, target). You never call this directly; `cli/commands.py`
  already does for you.
- `core.scope.ScopeGuard` / the engagement YAML — the same `-e` config and
  allow/deny lists AD uses (targets are just strings; a URL or hostname
  works the same as an AD hostname).
- `model.graph.GraphStore` — the same attack-graph store AD modules write
  into. Use the constants in `froot/domains/web/model/graph_kinds.py`
  (`WebNodeKind`/`WebEdgeKind`) rather than editing AD's vocabulary in
  `model/graph.py`; the store itself doesn't enforce a closed vocabulary.
  A web finding can point at the same node an AD module created (e.g. a
  leaked AD credential found on an exposed web endpoint), which is the
  main reason both domains share one graph instead of each keeping its own.
- `store.credentials.CredentialStore`/`CredKind` — `SESSION_COOKIE`,
  `BEARER_TOKEN`, and `API_KEY` already exist there for you; add more kinds
  if you need them.

## What's implemented

- **`proto/http_client.py`** is a working transport, not a skeleton:
  redirect policy (`follow_redirects`, per-request override via
  `follow_redirects=`/`allow_redirects=`), TLS verification toggle
  (`verify_tls`/`--insecure`), optional upstream proxy (`proxy`/`--proxy`),
  timeout (`timeout`, default 10s), and retry with exponential backoff on
  connection errors/timeouts (`max_retries`, `backoff_factor`). Auth
  material from `WebAuthContext` (cookies, bearer, API key, basic auth) is
  applied on `connect()`.
- **Modules:** `web.recon.fingerprint`, `web.enum.headers`,
  `web.enum.endpoints` (`--wordlist`), `web.enum.directories`
  (`--wordlist`), `web.access.login-bruteforce` (STATE_CHANGING, real
  `dry_run()`), and `web.cred.default-creds` (CREDACCESS, STATE_CHANGING,
  real `dry_run()`).
- **CLI:** `froot web <phase> <action> BASE_URL` with phase `all` sweeps
  (`froot web <phase> all BASE_URL`, read-only web modules only), auth and
  transport flags (`--cookie`, `--bearer-token`, `--api-key`, `--username`,
  `--password`, `--anonymous`, `--insecure`, `--proxy`), and the raw-request
  utility group `froot web http request METHOD URL` (`--data`, `--header`,
  `--follow-redirects/--no-follow-redirects`, `--timeout`).
- **Web graph queries:** no separate `froot web graph ...` group; use the
  existing graph-generic `froot acl from ... --to ... --path` query
  (default `--rights all`; `--rights interesting` filters AD's
  `INTERESTING_RIGHTS` only).

Still deliberately deferred: basic XSS/SQLi vulnerability probes (out of
Phase 0 scope — scope with the team before adding them) and a crawl utility
group.
