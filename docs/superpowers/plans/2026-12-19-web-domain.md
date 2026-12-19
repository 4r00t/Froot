# Web Domain Task List Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the web-domain tasks in `froot/domains/web/TASKS.md`: a production HTTP client, web graph vocabulary, first-wave modules, second-wave auth modules, and CLI utilities.

**Architecture:** Everything stays under `froot/domains/web/**` plus new tests under `tests/test_web_*.py`; never edit `froot/domains/ad/**` or `froot/cli/main.py`. Modules use the shared core contract, write into the shared `GraphStore`, and reach the network only through `HttpClient`.

**Tech Stack:** Python 3.10+, Click, requests, pytest/unittest.mock, existing Froot core/engine/graph.

**Spec:** `froot/domains/web/TASKS.md` and `froot/domains/web/README.md`

## Global Constraints

- Product code lives only under `froot/domains/web/`; tests live under `tests/`.
- Never edit `froot/domains/ad/**`, `froot/cli/main.py`, or `froot/model/graph.py`.
- Every web module id is `"web.<phase>.<name>"`; `Phase.CREDACCESS.value` is `"cred"`.
- All network traffic goes through `froot.domains.web.proto.http_client.HttpClient`.
- `STATE_CHANGING`/`DESTRUCTIVE` modules override `dry_run()`.
- Tests never make real network calls; mock `HttpClient`/`requests`.
- Basic XSS/SQLi vuln checks are explicitly deferred (out of scope per TASKS §4).

## Review Focus

- Following redirects must be optional per request and expose `Location` when disabled.
- Connection errors/timeouts must retry boundedly, then raise `HttpError` instead of hanging.
- Full-URL targets must be scope-checked before any raw HTTP command touches the network.
- Lockout guard must cap login attempts per username; dry-run must send zero requests and not put raw passwords in summaries.
- Web modules must work standalone (without a prior fingerprint run), and wordlist probing must ignore 404s while flagging open directory listings.

---

### Task 1: HttpClient, transport auth fields, and web CLI transport flags

**Files:**
- Modify: `froot/domains/web/proto/auth.py`, `froot/domains/web/proto/http_client.py`, `froot/domains/web/cli/auth_flags.py`, `froot/domains/web/cli/commands.py`
- Test: `tests/test_web_http_client.py`

**Interfaces:**
- `WebAuthContext` gains `verify_tls: bool = True`, `proxy: Optional[str] = None`; `from_cli(..., verify_tls=True, proxy=None)` preserves them even for `anonymous=True`.
- `WebAuthContext.credential_kind()` already includes basic `PASSWORD`; leave it alone.
- `HttpClient.__init__(auth, *, verify_tls: Optional[bool] = None, timeout: float = 10.0, follow_redirects: bool = True, proxy: Optional[str] = None, max_retries: int = 2, backoff_factor: float = 0.5, sleep=time.sleep)`:
  - `verify_tls`/`proxy` default from `auth` when `None`.
  - `connect()` creates session, applies `session.verify`, `session.proxies = {"http": proxy, "https": proxy}`, parses all cookie pairs from `session_cookie`, sets `Authorization: Bearer`, `X-API-Key`, and basic auth tuple when username+password exist.
  - `request(method, path, **kwargs) -> HttpResponse`: supports per-request `follow_redirects` (mapped to `allow_redirects`), per-request `timeout`/`verify`/`proxies` without duplicate-kwarg errors; joins URL with absolute-path passthrough and empty-path base URL preservation; retries only `requests.exceptions.ConnectionError`/`Timeout` with `backoff_factor * 2**attempt`, then raises `HttpError`.
- `web_auth_options` adds `--insecure` (`verify_tls=False`) and `--proxy`; `build_web_auth(..., insecure=False, proxy=None)` maps them into `WebAuthContext`; `_make_leaf_command` accepts and forwards both.

**Steps:**
- [ ] Write failing tests in `tests/test_web_http_client.py`: `test_auth_headers_cookies_and_basic_auth_configured`, `test_transport_fields_default_from_auth_and_override`, `test_follow_redirects_configurable_per_request`, `test_timeout_and_proxy_forwarded`, `test_connection_errors_retry_then_succeed_with_backoff`, `test_retry_exhaustion_raises_http_error`, `test_base_url_query_preserved_for_empty_path`, `test_auth_from_cli_keeps_transport_for_anonymous`.
- [ ] Run `pytest tests/test_web_http_client.py -q`; expect import/signature failures.
- [ ] Implement the signatures/behavior above.
- [ ] Run `pytest tests/test_web_http_client.py -q`; expect all pass.
- [ ] Commit: `git add froot/domains/web/proto froot/domains/web/cli tests/test_web_http_client.py && git commit -m "feat(web): harden HttpClient and wire transport flags"`.

### Task 2: Web graph vocabulary and node/id helpers

**Files:**
- Create: `froot/domains/web/model/graph_kinds.py`, `froot/domains/web/model/nodes.py`
- Test: `tests/test_web_graph_model.py`

**Interfaces:**
- `WebNodeKind`: `WEB_APP="WebApp"`, `ENDPOINT="Endpoint"`, `PARAMETER="Parameter"`, `TECHNOLOGY="Technology"`, `VULNERABILITY="Vulnerability"`.
- `WebEdgeKind`: `SERVES="Serves"`, `EXPOSES="Exposes"`, `USES_TECH="UsesTech"`, `VULNERABLE_TO="VulnerableTo"`; docstring defines direction (`WebApp->Endpoint`, `Endpoint->Parameter`, `WebApp->Technology`, `WebApp/Endpoint->Vulnerability`).
- `nodes.py`: `normalize_base_url(url) -> str` (strip trailing slash except root), `webapp_id(base_url) -> str` (`"webapp:<normalized>"`), `endpoint_id(base_url, path) -> str` (`"<webapp_id>:endpoint:<leading-slash-path>"`), `webapp_node(base_url, properties=None) -> Node`, `endpoint_node(base_url, path, properties=None) -> Node`, `technology_node(name, properties=None) -> Node` (`id="tech:<slug>"`, `kind="Technology"`).

**Steps:**
- [ ] Write failing tests: id normalization consistency for trailing slash, `webapp_node`/`endpoint_node` kinds+names+paths, technology slug id, all edge constants.
- [ ] Run `pytest tests/test_web_graph_model.py -q`; expect import errors.
- [ ] Implement constants/helpers with docstrings documenting edge direction and id conventions.
- [ ] Run tests green; commit `feat(web): add web graph vocabulary and node ids`.

### Task 3: `web.recon.fingerprint`

**Files:**
- Create: `froot/domains/web/modules/recon/fingerprint.py`
- Test: `tests/test_web_fingerprint.py`

**Interfaces:**
- `FingerprintModule(Module)`: `id="web.recon.fingerprint"`, `phase=Phase.RECON`, `impact=Impact.READ_ONLY`, `attack_ids=("T1595.002",)`.
- Pure helpers: `identify_technologies(headers: dict) -> list[dict]` (from `Server`, `X-Powered-By`, and `Set-Cookie` names like `PHPSESSID`/`JSESSIONID`/`ASP.NET_SessionId`; each dict `{"name","version","evidence"}`), `cookie_flag_findings(headers: dict) -> list[Finding]` (missing `Secure`/`HttpOnly`/`SameSite` per cookie, severity `"low"`), `STATIC_ASSET_PROBES = {"/wp-login.php": "WordPress", "/administrator/manifests/files/joomla.xml": "Joomla", "/sites/default/files/": "Drupal"}`.
- `run()`: GET `/` (follow redirects), upsert `WebApp` node, probe static paths with `follow_redirects=False` and add a `Technology` node for 200/3xx hits, upsert one `UsesTech` edge per unique tech, emit application/technology/cookie findings, return all as `graph_mutations`.

**Steps:**
- [ ] Write failing tests with mocked `HttpClient`: header technologies (`Server: nginx/1.25`, `X-Powered-By: PHP/8.2`), cookie flag findings, static probe adds WordPress, graph has WebApp + Technology nodes and `UsesTech` edge.
- [ ] Run failing; implement; run green; commit `feat(web): add web recon fingerprint module`.

### Task 4: `web.enum.headers`

**Files:**
- Create: `froot/domains/web/modules/enum/headers.py`
- Test: `tests/test_web_headers.py`

**Interfaces:**
- `SecurityHeadersModule`: `id="web.enum.headers"`, `phase=Phase.ENUM`, `impact=Impact.READ_ONLY`, `attack_ids=("T1595.002",)`.
- `REQUIRED_SECURITY_HEADERS: dict[str, tuple[str, str]]` lowercase header -> `(severity, label)` for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. HSTS is only required for `https://` targets.
- `missing_security_headers(headers: dict, base_url: str) -> list[tuple[str, str, str]]` returns `(header, severity, label)`.
- `run()`: GET `/`, emit one `Finding(summary="missing security header: <name>", severity=<sev>, data={"header": <name>})` per missing header; `raw={"present": [...], "missing": [...]}`.

**Steps:**
- [ ] Write failing tests: missing headers emit severities; case-insensitive header matching; all-present yields no findings; HSTS ignored for plain http target.
- [ ] Run failing; implement; run green; commit `feat(web): add web security headers enumeration`.

### Task 5: Wordlist helper and `web.enum.endpoints`

**Files:**
- Create: `froot/domains/web/model/wordlist.py`, `froot/domains/web/modules/enum/endpoints.py`
- Test: `tests/test_web_endpoints.py`

**Interfaces:**
- `DEFAULT_ENDPOINT_WORDLIST = ("admin", "login", "api", "robots.txt", ".git/HEAD", "health", "actuator/health")`
- `load_wordlist(path: Optional[str], default: tuple[str, ...]) -> list[str]`: built-in default when `path is None`; otherwise read lines, strip whitespace, skip blank/`#`; raise `ValueError` with path if missing/unreadable.
- `EndpointsModule`: `id="web.enum.endpoints"`, `phase=Phase.ENUM`, `impact=Impact.READ_ONLY`, option `--wordlist` default `None`.
- `run()`: ensure WebApp node exists, GET each normalized path (leading `/`) with `follow_redirects=False`; skip status 404; for other statuses upsert `Endpoint` node + `WebApp --Serves--> Endpoint` edge with properties `path`, `status_code`, `url`, `location`; emit info finding per discovered endpoint; catch `HttpError` per path and continue.

**Steps:**
- [ ] Write failing tests: default list used; custom wordlist file overrides and skips comments; 200/302 recorded, 404 skipped; endpoint node linked by `Serves` to matching WebApp id; normalized paths.
- [ ] Run failing; implement; run green; commit `feat(web): add endpoint enumeration module`.

### Task 6: `web.enum.directories`

**Files:**
- Create: `froot/domains/web/modules/enum/directories.py`
- Test: `tests/test_web_directories.py`

**Interfaces:**
- `DEFAULT_DIRECTORY_WORDLIST = ("admin/", "backup/", "uploads/", "assets/", "static/", "files/", "logs/", ".git/", ".svn/")`
- `is_directory_listing(resp) -> bool`: case-insensitive markers `<title>Index of /`, `<h1>Index of /`, `Directory listing for`, `Parent Directory</a>`, `[To Parent Directory]` in `resp.text`.
- `DirectoriesModule`: `id="web.enum.directories"`, `phase=Phase.ENUM`, `impact=Impact.READ_ONLY`, option `--wordlist` default `None`.
- `run()`: ensure WebApp node; GET each dir path forced to trailing `/` without following redirects; skip 404; record `Endpoint` node (`properties["directory"]=True`) + `Serves` edge for other statuses; open-listing responses emit `Finding(severity="high", summary="open directory listing: <path>")`; other responses emit info finding.

**Steps:**
- [ ] Write failing tests: listing detector positive/negative; high-severity finding only for open listing; custom wordlist; 404 skipped; graph node + Serves edge.
- [ ] Run failing; implement; run green; commit `feat(web): add directory enumeration module`.

### Task 7: Login helpers and `web.access.login-bruteforce`

**Files:**
- Create: `froot/domains/web/model/login.py`, `froot/domains/web/modules/access/login_bruteforce.py`
- Test: `tests/test_web_login_bruteforce.py`

**Interfaces:**
- `login.py`: `DEFAULT_FAILURE_MARKERS = ("invalid password","invalid credentials","incorrect","login failed","authentication failed","bad credentials")`; `parse_candidates(raw) -> list[str]` (comma-separated); `attempt_limit(ctx, threshold=5) -> Optional[int]` (uses `ctx.scope.config.lockout_guard_enabled`/`lockout_threshold_margin`, falls back to enabled+margin 2 when config absent; returns `None` only when guard disabled; otherwise `max(1, threshold - margin)`); `is_login_success(resp, failure_marker=None) -> bool` (marker absent when supplied; else 3xx true, 2xx true unless default failure marker, >=400 false).
- `LoginBruteforceModule`: `id="web.access.login-bruteforce"`, `phase=Phase.ACCESS`, `impact=Impact.STATE_CHANGING`, `attack_ids=("T1110.003",)`.
- Options: `--login-path` default `/login`, `--username-field` default `username`, `--password-field` default `password`, `--usernames` default `None`, `--passwords` default `None`, `--failure-marker` default `None`, `--lockout-threshold` int default `5`.
- `_planned_attempts(ctx) -> list[tuple[str,str,str]]`: username list defaults `[ctx.auth.username]` if set, password list defaults `[ctx.auth.password]` if set; returns `(username, password, path)` capped per username by `attempt_limit`; no duplicates.
- `dry_run(ctx)`: no `HttpClient`; reports paths, username count, attempt count, cap, and that no requests were sent; summaries never include raw passwords.
- `run(ctx)`: POST form data with `follow_redirects=False`; on success emit high finding (`data={"username","password","status_code"}`), add `Credential` to `ctx.store` when present, stop trying more passwords for that username, continue other usernames.

**Steps:**
- [ ] Write failing tests: helper parsing/success/limits; dry-run sends zero HTTP and omits raw password from summaries; threshold 5 + margin 2 caps at 3 attempts per user; success stops further passwords for that user and registers credential; failure marker overrides status heuristic.
- [ ] Run failing; implement; run green; commit `feat(web): add lockout-aware login brute-force module`.

### Task 8: `web.cred.default-creds`

**Files:**
- Create: `froot/domains/web/modules/cred/default_creds.py`
- Test: `tests/test_web_default_creds.py`

**Interfaces:**
- `DefaultCredProfile(technology, login_path, username_field, password_field, credentials)` frozen dataclass; `DEFAULT_CRED_PROFILES` for WordPress, Joomla, Drupal, Jenkins with common default pairs (at least `admin/admin`).
- `matching_profiles(tech_names: Iterable[str]) -> list[DefaultCredProfile]` case-insensitive substring match.
- `DefaultCredsModule`: `id="web.cred.default-creds"`, `phase=Phase.CREDACCESS`, `impact=Impact.STATE_CHANGING`, `attack_ids=("T1078.004",)`; options `--login-path` default `None`, `--lockout-threshold` int default `5`, `--failure-marker` default `None`.
- `run()`: read `UsesTech` edges from graph's WebApp node, match profiles, obey lockout cap per username; if none detected emit info finding saying to run `web.recon.fingerprint`; POST profile fields without following redirects; on success emit high finding + register credential + create `Vulnerability` node with `WebApp --VulnerableTo--> Vulnerability` edge; skip further creds for a profile after first success.
- `dry_run()`: same planned profile/attempt summary without HTTP or secrets in summaries.

**Steps:**
- [ ] Write failing tests: no tech nodes -> guidance finding and zero HTTP; WordPress tech node matches profile and probes `/wp-login.php` with `log`/`pwd`; successful login adds high finding, graph `VulnerableTo` edge, credential in store; dry-run no network; lockout cap enforced.
- [ ] Run failing; implement; run green; commit `feat(web): add default credential check module`.

### Task 9: Web CLI discovery, `all` sweep, and raw `web http request`

**Files:**
- Modify: `froot/domains/web/cli/commands.py`
- Test: `tests/test_web_cli_commands.py`

**Interfaces:**
- `register(cli)` calls `default_registry.discover(MODULE_PACKAGE)` before building phase groups, mirroring AD, so modules appear in the already-built Click tree.
- `_build_phase_group` adds an `all` command (web auth options) only when that phase has registered `web.*` modules; prints per-module outcome blocks and handles empty result.
- New `http` Click group attached to `web` with command `request METHOD URL`: options `--data`, repeatable `--header 'Name: value'`, `--follow-redirects/--no-follow-redirects` default False, `--timeout` float default 10.0, plus `web_auth_options`; checks `require_scope(state).check(url)` BEFORE network, builds web auth, calls `HttpClient.request(method, "", ...)`, prints status/headers/body, writes an audit record with `module_id="web.http.request"` and `impact=READ_ONLY`.
- No web graph command group is added: AD's `froot acl from --to --path` is already graph-generic across domains.

**Steps:**
- [ ] Write failing CLI tests with `CliRunner`: `froot web enum headers --help` exists after import; `froot web http request GET https://app.lab.local/login --anonymous` prints mocked response; out-of-scope URL exits nonzero and never constructs `HttpClient`; invalid header rejected; `froot web enum all https://app.lab.local --anonymous` runs mocked READ_ONLY enum modules and excludes access cred module.
- [ ] Run failing; implement; run green; commit `feat(web): wire web CLI discovery, all sweep, and raw http utility`.

### Task 10: Documentation/task-list update and full verification

**Files:**
- Modify: `froot/domains/web/TASKS.md`, `froot/domains/web/README.md`

**Steps:**
- [ ] Update TASKS checkboxes to checked; note XSS/SQLi checks deferred and AD `acl --path` covers web graph queries.
- [ ] Update README "What's still a stub" to list implemented HttpClient capabilities/utility group and remove stale stub claims.
- [ ] Run `.venv/bin/python -m pytest -q`; expect existing 104 + new tests all passing.
- [ ] Run `.venv/bin/froot web --help` and `.venv/bin/froot web http --help`; verify commands appear.
- [ ] Commit: `git add froot/domains/web/TASKS.md froot/domains/web/README.md && git commit -m "docs(web): update web task list and README for completed work"`.
