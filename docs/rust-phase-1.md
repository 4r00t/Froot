# Froot Rust — Phase 1 (Web Recon and Discovery)

Phase 1 adds the native Rust `froot-web` library crate and the `web` command group
to both `froot` and `froot-web`. Everything is read-only: commands send HTTP/TLS
requests and analyze responses, with no injection payloads or state-changing
operations.

## Commands implemented

| Command | Module id | What it does |
|---|---|---|
| `web fingerprint <URL>` | `web.fingerprint` | Identify web servers, languages/frameworks, CMS, and JS/CSS libraries from headers, cookies, meta generators, and HTML references |
| `web headers <URL>` | `web.headers` | Audit CSP, HSTS (HTTPS), X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS, information-disclosure headers, and Set-Cookie flags |
| `web tls <URL>` | `web.tls` | Inspect negotiated TLS protocol/cipher/ALPN and certificate subject, issuer, validity, SANs, hostname match, expiry, and self-signed status |
| `web crawl <URL>` | `web.crawl` | Breadth-first same-host crawl bounded by `--max-pages`/`--max-depth`; extracts pages, links, forms, and scripts; skips static assets and excluded paths/hosts |
| `web discover <URL>` | `web.discover` | Wordlist (or built-in) path discovery with soft-404 baseline suppression and sensitive-path findings |
| `web params <URL>` | `web.params` | Query parameter discovery by comparing baseline and probe responses (status, length, reflection, redirects, cookies) |
| `web fuzz <URL>` | `web.fuzz` | Bounded fuzzer replacing `FUZZ` in URL (and optionally body/headers) with wordlist entries; supports filters and method/body/content-type |
| `web scan <URL>` | `web.scan` | Safe sweep combining fingerprint, headers, TLS (HTTPS), bounded crawl, and content discovery |

## Shared authentication and transport options

Every `web` command accepts:

- `--cookie <COOKIE>` (repeatable)
- `--bearer-token <TOKEN>`
- `--api-key <KEY>` / `--api-key-header <NAME>` (default `X-API-Key`)
- `--header "Name: Value"` (repeatable)
- `--proxy <URL>`, `--insecure`, `--timeout <SECS>`
- `--follow-redirects` / `--no-follow-redirects`
- `--rate <MS>`, `--threads <N>`, `--retries <N>`
- `--exclude-host <HOST>`, `--exclude-path <PREFIX>`

Global options still apply: `--format text|json|markdown`, `--output FILE`,
`--state-dir DIR`, `--no-audit`, `--no-graph`, `--verbose`, `--dry-run`.

All commands run through the shared engine, so each run writes one audit record
and graph nodes/edges under `.froot/` unless disabled.

## Quick local test

```bash
source "$HOME/.cargo/env"
cargo build --workspace

# Terminal 1: local web lab
mkdir -p /tmp/froot-lab && cd /tmp/froot-lab
printf '<html><head><title>Lab</title></head><body><a href="/a">A</a></body></html>' > index.html
printf 'User-agent: *\nDisallow: /admin\n' > robots.txt
python3 -m http.server 18080 --bind 127.0.0.1

# Terminal 2
./target/debug/froot-web --no-audit --no-graph web scan http://127.0.0.1:18080/
./target/debug/froot-web web headers http://127.0.0.1:18080/
./target/debug/froot-web web crawl http://127.0.0.1:18080/ --max-pages 5
./target/debug/froot-web web discover http://127.0.0.1:18080/ --threads 5
./target/debug/froot-web web params "http://127.0.0.1:18080/?x=1"
printf 'a\nmissing\n' > /tmp/froot-lab/words.txt
./target/debug/froot-web web fuzz http://127.0.0.1:18080/FUZZ -w /tmp/froot-lab/words.txt
```

TLS review against a local self-signed HTTPS server:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/froot-lab/key.pem \
  -out /tmp/froot-lab/cert.pem -days 1 -subj "/CN=localhost"
openssl s_server -accept 18443 -cert /tmp/froot-lab/cert.pem \
  -key /tmp/froot-lab/key.pem -www &
./target/debug/froot-web web tls https://localhost:18443/
```

## Automated verification

```bash
source "$HOME/.cargo/env"
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo tree -p froot-web-cli   # no AD crate dependency
```

## Suggested practice targets (authorized labs only)

- Local: OWASP Juice Shop, DVWA, WebGoat, OWASP Broken Web Applications, nginx/WordPress Docker containers
- VulnHub: OWASP Broken Web Applications VM, DVWA, Metasploitable 2, BodgeIt/XVWA-style web VMs, Kioptrix (web services)
- TryHackMe: OWASP Juice Shop, DVWA, Web Fundamentals path rooms, Intro to Web Hacking rooms, Mr Robot, Simple CTF, Brooklyn Nine-Nine
- Hack The Box: Starting Point web boxes (e.g. Preignition, Included, Bike), Cap, Oopsie, Markup, Templated, Love, Node Blog (web recon surfaces)
- PortSwigger Web Security Academy: Information disclosure labs (fingerprinting/header/content discovery validation)
