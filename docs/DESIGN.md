# Project Design — DNS Firewall Server (CSE 324, Project #4)

> Working name: **Sentinel DNS** (placeholder, rename freely)
> Status: v0.3 — milestones 1–6 implemented: BIND 9 integration (zones, DNSSEC, RPZ firewall, query-log
> ingestion; contract in `BIND_INTEGRATION.md`), the `dnsctl` CLI, the web dashboard and the VM installer
> (`DEPLOY.md`). Milestone 7 measurements come from `scripts/measure.sh` on the VM (`docs/results/`).

---

## 1. Problem Definition

Every device on a network depends on DNS, yet a default resolver:
- trusts every answer it receives (vulnerable to spoofing / cache poisoning),
- happily resolves malware, phishing and tracking domains,
- gives administrators no visibility into what is being queried,
- is managed by hand-editing error-prone zone files.

**Goal:** build a DNS server for a local network that is *authoritative* for an internal zone, *recursive* (caching) for the internet, *secured* with DNSSEC, acts as a *DNS firewall* that blocks malicious domains, and is *manageable* through both a terminal tool and a web dashboard.

## 2. Requirements

### Functional (from Project List #4)
| ID | Requirement |
|----|-------------|
| F1 | Resolve internal names for the zone `lab.local` (forward) and `192.168.56.0/24` (reverse) |
| F2 | Support records: A, AAAA, CNAME, MX, NS, SOA, PTR, TXT |
| F3 | Recursive, caching resolution with forwarders for external names |
| F4 | DNSSEC: sign the internal zone (KSK + ZSK) and validate external answers |
| F5 | DNS firewall: block domains by category using RPZ (Response Policy Zones) |
| F6 | Manage records, blocklists and DNSSEC from a CLI (`dnsctl`) |
| F7 | Same management + live monitoring from a web dashboard |
| F8 | Query logging and statistics (queries/day, blocked, cache hit rate, latency) |

### Non-functional
| ID | Requirement |
|----|-------------|
| N1 | Security: recursion only for LAN (ACL), zone transfers restricted, rate limiting, dashboard login |
| N2 | Reliability: config validated (`named-checkconf/zone`) before every reload; automatic serial bump; rollback on failure |
| N3 | Performance: cached answers < 5 ms on LAN |
| N4 | Standards compliance: RFC 1034/1035 (DNS), RFC 4033–4035 (DNSSEC), RPZ |
| N5 | Usability: basic record edits possible from the dashboard with no DNS knowledge |

## 3. Technology Choices (Feasibility)

| Concern | Choice | Alternatives considered | Why |
|---------|--------|-------------------------|-----|
| DNS engine | **BIND 9** | dnsmasq, Unbound, Windows DNS | Only option with authoritative zones + DNSSEC signing + RPZ in one package |
| OS | **Ubuntu Server 24.04 (VirtualBox VM)** | WSL2, Docker | Realistic network; client VMs can use it in the demo |
| Core / CLI / API language | **Python 3** | Bash, Go | Fast to write, `dnspython` library, shared by CLI and GUI |
| CLI framework | `click` | argparse | Clean subcommands; already a Flask dependency |
| Web backend | **Flask** + REST JSON API | FastAPI, Django | Simple, enough for this scope |
| Web frontend | HTML + hand-written CSS design tokens + vanilla JS modules + Chart.js | React, Tailwind | No build step, works offline, exact control of the design |
| Stats storage | **SQLite** | PostgreSQL | Zero setup |
| Blocklists | StevenBlack hosts, URLhaus, OpenPhish | Commercial feeds | Free, categorized |

Cost: zero — fully open source; runs in a 1 vCPU / 1 GB RAM VM.

## 4. Architecture

```
                   LAN clients (Windows host, client VM, phone)
                                    │ DNS :53
                                    ▼
┌─────────────────────────── Ubuntu Server VM ────────────────────────────┐
│                                                                         │
│  ┌──────────────────────── BIND 9 (named) ────────────────────────────┐ │
│  │ ACL → RPZ firewall → Authoritative zones → Cache → Forwarders ──► Internet
│  │       (blocked?)     lab.local (signed)                            │ │
│  │                      56.168.192.in-addr.arpa                       │ │
│  └─────┬───────────────────────▲─────────────────────▲───────────────┘ │
│        │ query / rpz logs      │ zone files          │ rndc reload     │
│        ▼                       │                     │                 │
│  ┌─────────────┐    ┌──────────┴─────────────────────┴──────────┐      │
│  │Log collector│───►│        dnscore (shared Python core)        │      │
│  │ → SQLite    │    │ records · rpz · dnssec · stats · ops       │      │
│  └─────────────┘    └──────────┬─────────────────────┬──────────┘      │
│                                │                     │                 │
│                     ┌──────────▼───────┐  ┌──────────▼──────────┐      │
│                     │ dnsctl (terminal)│  │ Flask API + Web UI  │      │
│                     └──────────────────┘  │ HTTPS :443 (nginx)  │      │
│                                           └─────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────┘
```

**Key idea:** one shared core (`dnscore`) holds all logic. The CLI and the dashboard are thin front-ends over it, so they always behave the same.

### Query flow
1. Client asks for `ads.tracker.com`.
2. ACL check: if the client is not on the LAN, recursion is refused.
3. RPZ check: if the domain is on a blocklist, return `NXDOMAIN` and log it as *blocked* with its category.
4. If the name is in `lab.local`, answer from the signed zone (authoritative).
5. Otherwise answer from cache; on a miss, forward to 1.1.1.1 / 8.8.8.8, validate DNSSEC, cache, answer.

### Change flow (e.g. add a record)
`dnsctl record add A www 192.168.56.20` *or* the dashboard form →
validate input → render the zone with the change applied (SOA serial bumped) → `named-checkzone` on
the candidate (refused → HTTP 422 / exit 1, nothing saved) → commit to SQLite → write `db.lab.local.new`
→ atomic swap (old file kept as `.bak`) → `rndc reload lab.local` → named re-signs it (inline signing).

## 5. Components

### 5.1 BIND configuration
| File | Contents |
|------|----------|
All generated by Sentinel from its database (`named.conf.options` / `.local` only include them):

| File | Contents |
|------|----------|
| `/etc/bind/sentinel/options.conf` | ACL `trusted`, recursion for `trusted` only, forwarders, `dnssec-validation auto`, rate limiting, `response-policy { zone "rpz.local"; }`, statistics channel, query + RPZ logging |
| `/etc/bind/sentinel/zones.conf` | `dnssec-policy "sentinel"` (KSK + ZSK), `lab.local` (signed), reverse zone, `rpz.local` |
| `/var/lib/bind/sentinel/db.lab.local` | SOA, NS, A, AAAA, CNAME, MX, TXT records |
| `/var/lib/bind/sentinel/db.56.168.192.in-addr.arpa` | PTR records |
| `/var/lib/bind/sentinel/db.rpz.local` | Blocklist entries (`badsite.com CNAME .`) and allow rules (`CNAME rpz-passthru.`) |

### 5.2 `dnscore` modules
| Module | Responsibility |
|--------|----------------|
| `validators.py`, `zonefile.py`, `repositories/records.py` | Validate records, render zone files, bump serial |
| `policy.py`, `repositories/policies.py`, `bind/render.py` | Blocklists by category, custom block/allow, render config + RPZ zone |
| `bind/dnssec.py` | Live key status (KSK/ZSK), signatures, DS record |
| `bind/ops.py`, `bind/sync.py` | Write → `named-checkzone`/`named-checkconf` → atomic swap → `rndc` |
| `bind/logs.py`, `bind/statschannel.py`, `repositories/stats.py` | Query log into SQLite; queries/day, blocked, top categories, latency, cache hit rate |
| `services/changes.py` | Every change (dashboard and `dnsctl`): validate, save, publish to BIND, audit |
| `services/resolver.py` | Test queries for the Query Tester |

### 5.3 `dnsctl` — terminal tool
```
dnsctl status                         # BIND, DNSSEC, blocklist health
dnsctl record list|add|edit|del       # zone records
dnsctl block add|del|list <domain> [--category]
dnsctl blocklist update               # pull public lists
dnsctl dnssec status|sign
dnsctl test <name> [--type A]         # dig-like query with timing + AD flag
dnsctl stats [--today]                # same numbers as the dashboard
dnsctl logs [--follow] [--blocked]
dnsctl check                          # validate all config
```

### 5.4 Web dashboard (dark console style, from the reference image)
| Page | Contents |
|------|----------|
| **Dashboard** | 4 stat cards (Queries today, Threats blocked, Allowed + rate, Avg response + cache hit) · Recent threats blocked · Top blocked categories · System status (BIND, DNSSEC, Blocklist sync) |
| **Records** | Table of `lab.local` records; add/edit/delete modal with validation |
| **Policies** | Blocklist categories on/off; custom block/allow list |
| **Analytics** | Queries over time, by record type, top domains, top clients |
| **Threats** | Searchable log of blocked queries |
| **DNSSEC** | KSK/ZSK info, algorithm, expiry, sign button, DS record |
| **Query Tester** | Name + type → live answer, latency, AD flag |
| **Settings / Users** | Forwarders, ACL networks, admin password |

Design tokens: near-black background, monospace font (JetBrains Mono), blue accent, red = blocked, green = allowed/online, amber = medium severity.

### 5.5 REST API
```
GET  /api/status                 GET  /api/stats/summary
GET  /api/stats/timeseries       GET  /api/records
POST /api/records                PUT/DELETE /api/records/<id>
GET  /api/blocked/recent         GET  /api/blocked/categories
POST /api/policy/block           POST /api/blocklist/update
GET  /api/dnssec                 POST /api/dnssec/sign
POST /api/query                  POST /api/login · /api/logout
```

## 6. Security Design
- Recursion and dashboard restricted to the LAN ACL; `allow-transfer { none; }`
- Response Rate Limiting against amplification attacks
- Dashboard: scrypt-hashed passwords, server-side sessions, CSRF token, login rate limit, HTTPS via nginx
- All record input validated (hostname syntax, IP format, TTL range) before touching zone files
- System commands run with fixed argument lists, never shell strings
- DNSSEC protects `lab.local` answers and validates external answers

## 7. Test & Evaluation Plan (feeds "Results & Analysis")
| Test | Tool | Evidence |
|------|------|----------|
| Every record type resolves | `dig`, `dnsctl test` | Table/screenshot per type |
| Reverse lookup | `dig -x` | PTR answer |
| DNSSEC signed + validated | `dig +dnssec`, `delv` | RRSIG present, `ad` flag |
| Blocking works | `dig` a blocked domain | NXDOMAIN + entry in dashboard |
| Recursion refused outside ACL | query from non-LAN IP | REFUSED |
| Cache benefit | first vs repeat query | latency chart (e.g. 40 ms → 1 ms) |
| Load | `dnsperf` | queries/sec, latency |
| Unit tests | `pytest` on `dnscore` | ≥ 80% coverage |

## 8. Engineering Principles Mapping (10 marks)
- **Standards:** RFC 1034/1035, RFC 4033–4035, RPZ
- **Ethics / privacy:** query logs reveal browsing → 7-day retention, admin-only access, privacy notice
- **Sustainability:** caching reduces upstream traffic; small VM; open-source stack
- **Complex problem attributes:** conflicting requirements (security vs performance, blocking vs false positives), several interacting components, no single obvious solution

## 9. Project Structure
```
DNS server/
├── docs/       DESIGN.md, BIND_INTEGRATION.md, DEPLOY.md, results/, report, slides
├── dnscore/    shared Python core (bind/ = BIND files, rndc, DNSSEC state, log ingestion)
├── cli/        dnsctl
├── web/        Flask app, templates, static
├── deploy/     systemd unit, nginx site, AppArmor override, dnsctl wrapper
├── scripts/    install.sh (VM), measure.sh (test plan), vm/setup-vm.ps1 (VirtualBox)
└── tests/      pytest (e2e = browser, integration = live BIND)
```

## 10. Milestones
| # | Milestone | Output | Status |
|---|-----------|--------|--------|
| 1 | VM + BIND basic resolver | Clients resolve internet names | Done: `setup-vm.ps1` + `install.sh` |
| 2 | Zones + all record types | `lab.local` + reverse zone working | Done |
| 3 | DNSSEC | Signed zone, validation shown | Done (`dnssec-policy`, KSK + ZSK) |
| 4 | RPZ firewall + logging | Blocking + logs | Done (RPZ + query-log ingestion) |
| 5 | `dnscore` + `dnsctl` | Full CLI management | Done |
| 6 | Web dashboard | All pages on real data | Done |
| 7 | Tests + measurements | Results tables/charts | pytest done; `measure.sh` on the VM |
| 8 | Report + slides + demo rehearsal | Final submission | After the measurements |

## 11. Open Decisions
- [ ] Final project name
- [x] VirtualBox VM: Ubuntu 24.04, host-only network 192.168.56.0/24, server 192.168.56.10
- [ ] Team size and task split
- [ ] Optional extras (deferred): trained ML model, secondary DNS server, DNS-over-TLS
