# Sentinel DNS — DNS Firewall for a Lab Network

CSE 324 lab project #4 · Team $# · section 66_B1 · 7 weeks (5 Nov – 23 Dec 2026) · **Status: complete — implementation and testing done (12 Dec 2026)**

A DNS server for a lab network with DNSSEC, a DNS firewall and a web dashboard.
**BIND 9 answers the queries; Sentinel manages it.** Zones, firewall rules and query history live in
SQLite, and every change is written to BIND's configuration, zone files and response-policy zone (RPZ),
checked with `named-checkzone` / `named-checkconf` and applied with `rndc`.

**Live UI demo: https://xrenes.github.io/sentinel-dns/** (source: [`demo-site/`](demo-site/)) — a static,
clickable copy of the dashboard with sample data.
**Proposal:** [`docs/proposal/`](docs/proposal/)

## Progress tracker

| Week | Dates | Milestone | Status |
|------|-------|-----------|--------|
| W1 | 5–11 Nov | Planning & proposal slides | ✅ Done |
| W2 | 12–18 Nov | Proposal presentation (12 Nov); basic DNS: BIND, zones, recursion, RPZ, database | ✅ Done |
| W3 | 19–25 Nov | DNSSEC & threat feeds; records page | ✅ Done |
| W4 | 26 Nov–2 Dec | Firewall & management: validation, rate limiting, allow/block rules, policies page, `dnsctl` | ✅ Done, plus per-device blocking |
| W5 | 3–9 Dec | All features complete: integration on the VM, AppArmor, HTTPS, login security, users & roles | ✅ Done — Devices pages, protection switch |
| W6 | 10–16 Dec | Testing & measurement | ✅ Done — 514 automated tests pass; VM measurements 20/20; live HTTPS check 16/16 |
| W7 | 17–23 Dec | Final report, demo & submission | ✅ System ready for the demo (23 Dec) |

Legend: ✅ done · 🔄 in progress · ⬜ planned

### Week-by-week tasks

<details open>
<summary><b>W1 — Planning & proposal</b> ✅</summary>

- [x] VM, network, static IP; slides: title, problem, scope — *Sayed Ifti Ahmed*
- [x] Study DNSSEC; slides: OS concepts, design — *Mackrajul*
- [x] Select threat feeds; slides: tools, plan, work split — *MD. Kaikobad*
- [x] Dashboard mock-up; slides: timeline, challenges, demo — *Rituparna Banik*
</details>

<details open>
<summary><b>W2 — Proposal presentation & basic DNS</b> ✅</summary>

- [x] Proposal presented (12 Nov)
- [x] BIND, both zones (`lab.local` + reverse), all record types — *Sayed Ifti Ahmed*
- [x] Recursion ACL, forwarders — *Mackrajul*
- [x] RPZ zone set up — *MD. Kaikobad*
- [x] Database & dashboard skeleton (static UI demo) — *Rituparna Banik*
</details>

<details open>
<summary><b>W3 — DNSSEC & feeds</b> ✅</summary>

- [x] Record tests, reverse zone — *Sayed Ifti Ahmed*
- [x] Keys, signing, DS record — *Mackrajul*
- [x] Feed download & parsing (StevenBlack, Phishing Army, URLhaus, EasyPrivacy, NoCoin) — *MD. Kaikobad*
- [x] Records page — *Rituparna Banik*
</details>

<details open>
<summary><b>W4 — Firewall & management</b> ✅</summary>

- [x] `install.sh` — *Sayed Ifti Ahmed*
- [x] Validation, rate limiting — *Mackrajul*
- [x] Categories, allow/block rules, **per-device blocking** — *MD. Kaikobad*
- [x] Policies page, `dnsctl` — *Rituparna Banik*
</details>

<details>
<summary><b>W5 — All features complete</b> ✅</summary>

- [x] Integrate all parts on the VM (`scripts/vm/bootstrap.sh` + `install.sh`) — *Sayed Ifti Ahmed*
- [x] Permissions, AppArmor, HTTPS, login security — *Mackrajul*
- [x] systemd timer, threat log — *MD. Kaikobad*
- [x] Users & roles, analytics — *Rituparna Banik*
</details>

<details>
<summary><b>W6 — Testing & measurement</b> ✅</summary>

- [x] Full install test on the VM, bug fixes; T1–T3 records, reverse zone, LAN answers — *Sayed Ifti Ahmed*
- [x] Security tests: T4/T5 DNSSEC (RRSIG, KSK/ZSK, validation), T8 ACL refused, T12 HTTPS — *Mackrajul*
- [x] Firewall tests: T6/T7 RPZ blocking and logging, protection switch on/off — *MD. Kaikobad*
- [x] `measure.sh` 20/20 on the VM; T9–T11 cache, load test, `dnsctl check`; Devices pages — *Rituparna Banik*
</details>

<details>
<summary><b>W7 — Final report, demo & submission</b> ✅ system ready</summary>

- [ ] Report sections; demo: records — *Sayed Ifti Ahmed*
- [ ] Report sections; demo: DNSSEC — *Mackrajul*
- [ ] Report sections; demo: blocking — *MD. Kaikobad*
- [ ] Report editing; demo: dashboard — *Rituparna Banik*
</details>

## Team $# (CSE 324, section 66_B1)

| Member | Student ID | GitHub | Role |
|--------|-----------|--------|------|
| Sayed Ifti Ahmed (lead) | 241-15-227 | [@Xrenes](https://github.com/Xrenes) | VM, BIND, zones, integration, `install.sh` |
| Rituparna Banik | 241-15-726 | [@RituparnaBanik](https://github.com/RituparnaBanik) | Dashboard, `dnsctl`, testing and measurements |
| All Mackrajul | 241-15-691 | | DNSSEC and server hardening |
| MD. KAIKOBAD | 232-15-654 | | DNS firewall and threat feeds |

Work was split equally as planned in the proposal: each member owned one part of the system, its tests and
one part of the report and demo (25% each; see the week-by-week tasks above).

## Features

| Page | What it does |
|------|--------------|
| **Top bar** | **PROTECTION ON/OFF** master switch on every page (admin): off = Sentinel still answers every lookup but blocks nothing, with a red banner until it is back on (`dnsctl protection on/off`) |
| **Dashboard** | Live stat cards, recent threats, top blocked categories, system status; traffic analysis for 24 h / 7 d (traffic, latency & cache, top domains, top devices) |
| **Devices** | Every device that uses the server (name, IP, active now / idle, lookups, blocked, threats); each device has its own page: live activity feed (filter, search, click for real IPs), apps and sites with estimated time, traffic graph, top sites, blocked categories and domains, rename, cut off the Internet, block or allow an app for that device |
| **Firewall** | Block or allow a site for every device, **one device**, or a whole network (subnet); cut a device off the Internet; one-click block/allow of apps (Facebook, TikTok, YouTube, Netflix…); turn blocklist categories on/off, download the real threat feeds (StevenBlack, Phishing Army, URLhaus, EasyPrivacy, NoCoin; refreshed every 6 h on the server), custom allow/block rules |
| **Threats** | Searchable, filterable, paginated log of blocked queries with live refresh and one-click *Unblock*; click a row for details and the site's real IP addresses |
| **Domains** | Manage `lab.local` and its reverse zone: add/edit/delete A, AAAA, CNAME, MX, TXT, NS, SRV, CAA, PTR; view the generated BIND zone file |
| **Query Tester** | Resolve any name and see the answer, RCODE, who answered (local zone / RPZ / upstream) and DNSSEC flag |
| **Settings** | Forwarders, recursion ACL, log retention, client-IP anonymisation, rate limiting, DNSSEC status and DS record; accounts (admin / viewer), password change, login activity, audit trail |

## Security

- **Passwords** are hashed with scrypt and must be 10–128 characters, not a common password and
  not contain the username. At most 4 hashes are computed at once, so a login flood cannot exhaust
  the host (extra requests get HTTP 503).
- **Sessions** are stored server-side (only a SHA-256 of the token is kept), so logout and password
  changes really end sessions; lifetime is 8 h absolute and 2 h idle.
- **Brute force:** attempts are counted *before* the password is checked, per IP + username
  (5 / 5 min) and per IP (30 / 5 min). Password changes (5 / 15 min) and the Query Tester
  (60 / min) are rate-limited too (HTTP 429 with `Retry-After`).
- **Behind a reverse proxy** (`SENTINEL_TRUSTED_PROXY`) these limits and the login log use each
  visitor's real address; forwarded headers from any other host are ignored. Request bodies are
  capped at 64 KiB and idle connections are closed after 30 s.
- CSRF tokens on every write, strict Content-Security-Policy, `Cache-Control: no-store` on pages and
  API responses, HSTS when served over HTTPS, role checks on every mutating endpoint, and an audit
  trail of admin actions, logins, lockouts and logouts.
- Input validation rejects control characters everywhere, which prevents zone-file injection; all
  SQL is parameterised.
- `instance/` (database, secret key, first-run credentials) is private to the service account
  (POSIX mode 0700, owner-only ACL on Windows); secret files are created atomically with mode 0600.

## Quick start (Windows or Linux)

```bash
python -m venv .venv
.venv/Scripts/activate            # Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
python run.py                     # waitress on http://127.0.0.1:8080
```

On the first start the app creates `instance/sentinel.db`, generates 7 days of realistic demo traffic
and creates the **admin** account. The generated password is written to
`instance/initial_admin_password.txt`. The first sign-in forces a password change, and the file is
deleted automatically afterwards. To choose the first password yourself, start with
`SENTINEL_ADMIN_PASSWORD=...` (it must satisfy the password policy).

### Serving on the lab network

`run.py` refuses to listen on a non-loopback address over plain HTTP, because passwords and session
cookies would cross the LAN unencrypted. Put an HTTPS reverse proxy (nginx, Caddy, IIS, ...) in front:

- **Proxy on the same machine (recommended):** keep Sentinel on 127.0.0.1 and start it with
  `SENTINEL_SECURE_COOKIES=true SENTINEL_TRUSTED_PROXY=127.0.0.1`. Only the proxy is reachable from the LAN.
- **Proxy on another machine:** set `SENTINEL_HOST=<this machine's LAN IP>`, `SENTINEL_SECURE_COOKIES=true`
  and `SENTINEL_TRUSTED_PROXY=<proxy IP>`, and firewall the port so only the proxy can reach it.

`SENTINEL_TRUSTED_PROXY` lets Sentinel see each visitor's real address for the login limits and the
login log; `X-Forwarded-For` headers from any other host are ignored. For an isolated classroom demo
only, you can accept plain HTTP explicitly with `SENTINEL_ALLOW_INSECURE_HTTP=1`.

## Configuration (environment variables)

| Variable | Default | Meaning |
|----------|---------|---------|
| `SENTINEL_MODE` | `demo` | `demo` simulates traffic (any OS); `bind` manages the local BIND 9 (Linux): changes are written to its files and applied with `rndc`, and named's query log feeds the dashboard |
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8080` | Listening address (see *Serving on the lab network*) |
| `SENTINEL_SECURE_COOKIES` | `false` | Set `true` behind HTTPS (also turns on HSTS) |
| `SENTINEL_ALLOW_INSECURE_HTTP` | unset | `1` allows plain HTTP on a network address (lab demos only) |
| `SENTINEL_TRUSTED_PROXY` | unset | IP address of the HTTPS reverse proxy whose `X-Forwarded-For` / `-Proto` headers are trusted |
| `SENTINEL_SECRET_KEY` | generated in `instance/secret_key` | Session signing key, at least 32 characters |
| `SENTINEL_ADMIN_PASSWORD` | random, must be changed at first sign-in | Password for the first admin account |
| `SENTINEL_TZ` | the server's local time zone | IANA zone (e.g. `Asia/Dhaka`) for "today" and the hourly/daily charts |
| `SENTINEL_BACKGROUND_JOBS` | `true` | Housekeeping thread: applies log retention, removes login events older than 30 days and expired sessions |
| `SENTINEL_ZONE` / `SENTINEL_REVERSE_ZONE` | `lab.local` / `56.168.192.in-addr.arpa` | Managed zones |
| `SENTINEL_INSTANCE_DIR` / `SENTINEL_DB` | `instance/` / `instance/sentinel.db` | Where the private data lives |
| `SENTINEL_BIND_CONF_DIR` / `_ZONE_DIR` / `_KEY_DIR` | `/etc/bind/sentinel` / `/var/lib/bind/sentinel` / `/var/lib/bind/keys` | bind mode: generated includes, zone files, DNSSEC keys |
| `SENTINEL_BIND_LOG` / `SENTINEL_BIND_STATS_URL` | `/var/log/named/queries.log` / `http://127.0.0.1:8053/json/v1` | bind mode: named's query log and statistics channel |

The remaining bind-mode settings (rndc, checkers, server/port, RPZ zone name) are listed in
`docs/BIND_INTEGRATION.md` §2.

Admin CLI: `python manage.py create-user alice --role viewer` · `python manage.py reset-password admin`

DNS CLI (bind mode; installed as `dnsctl` on the VM): `dnsctl status` · `dnsctl record add A printer 192.168.56.40` ·
`dnsctl block add bad.example --category malware` · `dnsctl block add youtube.com --device 192.168.56.50` · `dnsctl test www.lab.local` · `dnsctl logs --follow` · `dnsctl protection off|on` · `dnsctl acl 192.168.56.0/24 192.168.137.0/24` · `dnsctl --help`

Windows host: `scripts\windows\sentinel-dns.ps1 install -Server 192.168.56.10` puts an on/off switch in the taskbar (this PC uses Sentinel only while it is ON and answering); `scripts\windows\hotspot-dns.ps1 on` lets phones on the laptop's Mobile Hotspot use the VM directly, so each phone shows on Devices.

## Tests

```bash
python -m pytest --cov=dnscore --cov=web --cov=cli   # unit, API, CLI, deployment and browser tests
python -m pytest -m e2e                               # only the headless Edge/Chrome tests
sudo .venv/bin/python -m pytest -m bind tests/integration   # Linux + BIND 9: live tests on a throwaway named
```

## Project layout

```
dnscore/            shared core used by the dashboard and dnsctl
  validators.py     input validation (domains, IPs, records)   zonefile.py   BIND zone-file renderer
  policy.py         device → allow → block → feed engine
  bind/             BIND 9: render config + RPZ, check/swap/rndc, DNSSEC state, query-log ingestion, stats
  repositories/     SQLite data access (incl. sessions)        services/     changes, resolver, status, bootstrap
  demo/             realistic traffic simulator                schema.sql    database schema
cli/dnsctl.py       terminal tool (same change services as the dashboard)
web/                Flask app: auth, security, page views, JSON API (/api/*)
  templates/        Jinja pages                                static/       CSS, JS modules, icons, font, Chart.js
deploy/             systemd unit, nginx site, AppArmor override, dnsctl wrapper, service settings
scripts/            install.sh (VM), measure.sh (test plan), client_latency.py (LAN client), vm/setup-vm.ps1,
                    build_static_demo.py (rebuilds demo-site/)
demo-site/          static, clickable copy of the dashboard with sample data (GitHub Pages)
tests/              pytest suite (tests/e2e = browser, tests/integration = live BIND)
docs/               REPORT.md (project report), DESIGN.md, BIND_INTEGRATION.md, DEPLOY.md, DEMO.md (demo script),
                    results/ (measurements), report/img/ (screenshots)
```

## Tech stack

Python 3.12 · Flask · waitress · SQLite · dnspython · vanilla JS (ES modules) · Chart.js 4.5 ·
Lucide icons · Geist Mono font. All front-end assets are served locally, so the dashboard works on an
offline lab LAN.
