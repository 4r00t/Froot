# Web domain (owned by Yahya)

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
  modules/
    recon/           Module subclasses, phase=Phase.RECON
    enum/            Module subclasses, phase=Phase.ENUM
    access/          Module subclasses, phase=Phase.ACCESS
    TEMPLATE.py.example   copy this to start a new module
  cli/
    auth_flags.py    --cookie/--bearer-token/--api-key/... click options
    commands.py      wires `froot web <phase> <action>`, auto-discovers modules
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
  into. Use your own `kind` strings for web-specific node/edge types (the
  store doesn't enforce a closed vocabulary), or add a
  `froot/domains/web/model/graph_kinds.py` with your own constants the way
  AD keeps `NodeKind`/`INTERESTING_RIGHTS` in `model/graph.py`. A web
  finding can point at the same node an AD module created (e.g. a leaked
  AD credential found on an exposed web endpoint), which is the main
  reason both domains share one graph instead of each keeping its own.
- `store.credentials.CredentialStore`/`CredKind` — `SESSION_COOKIE`,
  `BEARER_TOKEN`, and `API_KEY` already exist there for you; add more kinds
  if you need them.

## What's still a stub

`proto/http_client.py` is a minimal skeleton (connect/request/close) —
redirect policy, TLS verification toggles, proxying through Burp/mitmproxy,
retry/backoff, and anything else real web testing needs should be built out
there. `cli/commands.py` only wires `recon`/`enum`/`access`/`cred` phases
and no utility groups yet — add a `froot/domains/web/cli/commands.py`
group the same way AD's `ldap`/`acl`/`adcs` groups are added in
`froot/domains/ad/cli/commands.py::register()`, once you know what web's
equivalent utility surface should be (e.g. a raw-request group, a crawl
group).
