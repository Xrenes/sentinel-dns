# Sentinel DNS: A Secure, Manageable DNS Server for a Lab Network

**CSE 324 – Operating Systems Lab · Lab Project #4: Setting up a DNS (Domain Name System) Server**
Department of Computer Science and Engineering, Daffodil International University

| | |
|---|---|
| Team | _[Name – ID]_ · _[Name – ID]_ · _[Name – ID]_ (fill in) |
| Submitted to | _[Course teacher, designation]_ |
| Submission date | _[date]_ |
| Deliverables | source code, tests, deployment scripts, measurement results (`docs/results/`), demo script (`docs/DEMO.md`), slides |

---

## Abstract

We built and deployed a DNS server for a lab network on **BIND 9** (Ubuntu 24.04 LTS in a VirtualBox VM). The server is authoritative for `lab.local` and its reverse zone, **signs `lab.local` with DNSSEC** (separate KSK and ZSK, ECDSA P-256, keys and signatures managed automatically by BIND's `dnssec-policy`), resolves and **validates** external names for lab clients only, and blocks malicious or unwanted domains with a **response-policy-zone (RPZ) DNS firewall** fed by real public threat feeds (about 340,000 names in eight categories, refreshed every 6 hours), administrator rules and a lexical ML detector for machine-generated names.

Hand-editing BIND files is the main source of DNS outages, so we added a management layer, **Sentinel**. Sentinel keeps zones, rules and settings in SQLite and *generates* BIND's configuration, zone files and policy zone from them. Every change, whether made from the web dashboard or the `dnsctl` terminal tool, is validated, checked with `named-checkzone`/`named-checkconf` **before it is saved**, swapped in atomically and applied with `rndc`. BIND's own query log flows back into analytics.

On the VM, all **20 of 20** scripted checks passed:
- every record type and the reverse lookup;
- signatures with separate KSK and ZSK, and validation (AD flag);
- RPZ blocking and its log entry;
- REFUSED outside the ACL;
- cache benefit (169 ms → 0 ms);
- a `dnsperf` load test at 1,190 queries/s with 0 % loss;
- HTTPS dashboard and `dnsctl check`.

From a LAN client, all 1,800 paced queries were answered with a median of **2.8 ms** and a 95th percentile of 5.7 ms. Unpaced bursts showed the server's response rate limiting at work. The code base has 400+ automated tests with **97 % line coverage**, plus live tests against a real `named`.

---

## 1 Introduction and complex problem definition

### 1.1 Background

Almost every network connection starts with a DNS lookup, which makes an organisation's DNS server three things at once:

1. the **authoritative directory** of its own hosts (servers, printers, lab PCs) and their reverse (PTR) names;
2. the **recursive resolver and cache** its devices use to reach the Internet;
3. a **control point**. A malicious name blocked at the resolver protects every device on the network before any connection to a phishing page, malware host or command-and-control server is made.

Plain DNS has three well-known weaknesses:
- **Answers are not authenticated.** Cache-poisoning attacks such as the 2008 Kaminsky attack [16] can redirect users silently. DNSSEC [4–6] fixes this by signing records.
- **Open resolvers are abused** for reflection and amplification DDoS [17]. A server must answer recursive queries only for its own clients and rate-limit identical answers.
- **The administrator works blind.** BIND is configured with text files, where a typo or a forgotten SOA serial breaks a zone or silently stops changes from spreading. Its logs are plain text, with no view of what the network resolves or blocks.

### 1.2 Problem statement

Project #4 of the course project list asks us to *"configure a DNS server using software like BIND or dnsmasq to handle domain name resolution for a network … setting up zone files, managing DNS records (A, AAAA, CNAME, MX, etc.), and implementing DNSSEC for security."*

The engineering problem we set ourselves is to build that server for a lab network **and make it safe and observable to operate**. A lab administrator who is not a BIND expert must be able to:
- change records and firewall rules without ever breaking DNS;
- show that local answers are authentic and external answers validated;
- see what devices resolve and what was blocked and why;
- do all of this while respecting the privacy of the people using the network.

### 1.3 Objectives

| # | Objective | Section |
|---|-----------|---------|
| O1 | Authoritative DNS for `lab.local` and `56.168.192.in-addr.arpa` with A, AAAA, CNAME, MX, TXT, NS and PTR records | 4.4 |
| O2 | DNSSEC: sign `lab.local` with separate KSK and ZSK and automatic key/signature management; validate external answers | 4.5 |
| O3 | Recursive, caching resolution **only for the lab** (ACL), protected against amplification abuse (response rate limiting), no zone transfers, no version disclosure | 4.3 |
| O4 | DNS firewall: block domains by category (RPZ), administrator allow/block rules, ML detection of machine-generated names | 4.6 |
| O5 | Safe management from a web dashboard **and** a CLI: validated, atomic, audited changes; roles | 4.8, 4.9 |
| O6 | Observability: query and threat logs, analytics and live status, taken from BIND itself | 4.7 |
| O7 | Reproducible deployment on a VirtualBox VM, automated tests and a measured test plan | 4.2, 5 |

### 1.4 Why this is a complex engineering problem

The course outline maps the lab project (CO3) to the complex-engineering-problem attributes below; we use its definitions. Section 6.4 gives the full evidence.

| Attribute | How it appears in this project |
|-----------|--------------------------------|
| **EP1** Depth of knowledge | DNS protocol and zone semantics [1–3], DNSSEC key roles and signature timing [4–6, 9], BIND's RPZ, rate limiting and inline signing [18], Linux users/groups, systemd sandboxing and AppArmor, TLS and web-application security [14, 20] |
| **EP2** Range of conflicting requirements | Security vs availability (rate limiting can drop legitimate bursts); blocking vs false positives; logging for analytics vs privacy; easy changes vs a server that must never break |
| **EP3** No obvious solution | Keeping a database and BIND consistent; refusing a bad change *before* it is saved; turning two unrelated BIND log lines into one "blocked" event; reporting honest metrics when BIND's logs carry no latency |
| **EP4** Familiarity of issues | Rarely documented behaviour found during the project: BIND applies RPZ updates on a 60-second timer by default; AppArmor confines `named`; VirtualBox on a Hyper-V host runs in a degraded "snail" mode (§7.4) |
| **EP5** Social implications (accountability, authenticity, security) | Audit trail of every change (accountability), DNSSEC (authenticity), filtering decides what users may reach, query logs reveal browsing behaviour (privacy) |
| **EP7** Interdependence | BIND, the OS (permissions, AppArmor, systemd), the web application, SQLite, the virtual network and the DNSSEC chain of trust must all agree. A change in one place is validated by another (`named-checkconf`) before it takes effect |

### 1.5 Scope and assumptions

- **Network:** one server on the VirtualBox host-only network `192.168.56.0/24` (server `192.168.56.10`, Windows host `192.168.56.1`). Upstream resolution goes through the VM's NAT adapter.
- **Use:** lab only. Nothing is published on the Internet.
- **Deferred optional extras:** a trained ML model, a secondary DNS server and DNS-over-TLS/HTTPS (§8).
- **Zone name:** `lab.local` follows the convention of the lab brief, and the name is configurable (`SENTINEL_ZONE`). RFC 6762 reserves `.local` for multicast DNS, so a production deployment should use a sub-domain of a registered domain, `home.arpa` (RFC 8375) or the `.internal` name ICANN reserved for private use in 2024 [25] (§5.6).

---

## 2 Feasibility study and gap analysis

### 2.1 Technical feasibility: choosing the DNS engine

| Engine | Authoritative zones | Signs its own zones (DNSSEC) | Validates (DNSSEC) | Response policy zones | Notes |
|--------|:---:|:---:|:---:|:---:|-------|
| **BIND 9** [18] | yes | **yes**, automatic keys (`dnssec-policy`) | yes | **yes** | reference implementation, Ubuntu package (9.18 ESV) |
| dnsmasq | limited | no | yes | no (host-file blocking) | forwarder plus DHCP for small networks |
| Unbound | local data only | no | yes | yes, since 1.10 [23] | validating recursive resolver, not an authoritative server |
| PowerDNS (Auth + Recursor) | yes | yes | yes | yes (Recursor) | two separate daemons, database back-ends |
| Technitium DNS Server | yes | yes, since v8 [24] | yes | blocklists | different engine with its own web console |
| Windows Server DNS | yes | yes | yes | DNS policies | needs a Windows Server licence |

The course allows BIND or dnsmasq. **BIND 9** is the only one of the two, and one of few engines overall, that provides authoritative zones, DNSSEC signing with automatic key management, validation and RPZ in one daemon. Ubuntu 24.04 packages it as BIND 9.18. dnsmasq can validate DNSSEC but cannot sign a zone, so it cannot meet O2. **Decision: BIND 9.**

### 2.2 Operational feasibility

- **Resources:** it runs in a VM on the team's existing PC (2 vCPU, 4 GB RAM). Measured idle and load figures are in §5.
- **Installation:** one command (`sudo bash install.sh`, §4.2). Undo steps are documented in `docs/DEPLOY.md`.
- **Daily use:** any browser (HTTPS) or a terminal (`dnsctl`). All front-end assets are local, so it also works on an isolated LAN.
- **Skills:** Linux administration and shell scripting (course weeks 1–5) plus Python. BIND, DNSSEC and web security were learned during the project (EP1).

### 2.3 Economic feasibility

Every component is free and open source:
- BIND 9 (MPL 2.0), Ubuntu, Python, Flask (BSD), SQLite (public domain), nginx (BSD), dnspython (ISC), Chart.js (MIT), VirtualBox.

The cost is therefore the team's time and an existing PC. The comparable options cost money: a Windows Server licence, or a commercial cloud DNS-filtering subscription beyond small free tiers.

### 2.4 Schedule feasibility

The work was split into eight milestones with clear outputs (§7.2): VM and resolver → zones → DNSSEC → RPZ firewall and logging → core library and CLI → dashboard → tests and measurements → report and presentation. Each milestone produced something that could be tested on its own, so delays could not cascade unnoticed.

### 2.5 Gap analysis

| Requirement | Plain BIND 9 | Pi-hole / AdGuard Home | Technitium / Windows DNS | Cloud DNS filter | **Sentinel (ours)** |
|-------------|:---:|:---:|:---:|:---:|:---:|
| Authoritative zones for the organisation | yes | simple local records only | yes | no | **yes** |
| DNSSEC signing of own zones | yes (manual config) | no | yes | no | **yes (automatic)** |
| DNS firewall with categories and allow rules | RPZ files edited by hand | yes | yes | yes | **yes (RPZ, generated)** |
| Change is validated before it goes live | at reload time only | n/a | product-specific | n/a | **yes, before it is saved** |
| Web UI and query analytics | no | yes | yes | yes | **yes** |
| CLI with the same features | partly (rndc) | partly | partly | API | **yes (`dnsctl`)** |
| Queries stay on the local network | yes | yes | yes | **no** (third party) | **yes** |
| Fits the course (BIND, Linux) and costs nothing | yes | no | no / licence | no | **yes** |

Four gaps follow from the table:

| Gap | Existing tools | Shortfall |
|-----|----------------|-----------|
| **G1** | Ad-blocking appliances (Pi-hole, AdGuard Home) | Friendly analytics, but they are not authoritative servers for an organisation's zones and cannot sign them with DNSSEC. |
| **G2** | BIND | Every DNS feature, but no management plane: no validation workflow (a typo shows up only when the zone fails to load), no analytics, and RPZ zones kept by hand. |
| **G3** | Technitium, Windows Server | Feature-complete, but they replace BIND with another engine or need a commercial OS. |
| **G4** | Cloud filters | Every query goes to a third party; they need Internet access and a subscription. |

**Sentinel's contribution** is to keep the standard engine (BIND) and add what it lacks:
- validated, atomic, audited changes;
- DNSSEC with automatic keys;
- an RPZ firewall with categories, allow rules and ML detection;
- analytics built from BIND's own logs;
- the same capabilities in a GUI and a CLI;
- all of it entirely local.

### 2.6 Risk analysis

| Risk | Impact | Mitigation in the design |
|------|--------|--------------------------|
| A bad change takes DNS down | all name resolution fails | Candidate zone checked with `named-checkzone` before the database commit; config checked as a whole with `named-checkconf`; atomic file swap with `.bak` copy; installer restores the original BIND config if generation or checking fails |
| DNSSEC keys or signatures lapse | validating clients fail | `dnssec-policy` generates keys and re-signs automatically: signatures valid 14 days, refreshed 5 days before expiry, ZSK rolled every 90 days |
| False positives block legitimate sites | users lose access | Allow rules beat every block source; categories can be switched off; one-click *Unblock*; ML threshold 0.85 and ML blocking only while its category is on |
| Query logs leak browsing behaviour | privacy harm | 7-day retention (1–90 configurable), optional client anonymisation, HTTPS, private instance directory (mode 0700) |
| Management plane compromised | attacker controls DNS | Hardened web app (§4.9), least-privilege service user, systemd sandbox, AppArmor, TLS |
| Amplification abuse | the server attacks third parties | Recursion only for the ACL, response rate limiting, `allow-transfer { none; }` |
| Upstream resolvers unreachable | external names fail | `forward first` falls back to iterative resolution; answers are cached |

---

## 3 Methodology

### 3.1 Development process

We followed an iterative, milestone-driven process with these engineering controls:

1. **Requirements first.** The project brief and the assessment rubric were turned into objectives (§1.3). A design document (`docs/DESIGN.md`) records the architecture, technology choices and test plan.
2. **Contract before code.** Before integrating BIND we fixed its interfaces (paths, generated files, Python modules, error stages, CLI) in `docs/BIND_INTEGRATION.md`. Code, CLI, scripts and tests were then written against that contract.
3. **Test-driven development.** For each behaviour we wrote a failing test first (RED), implemented it (GREEN), then refactored, with coverage kept at or above 80 %. External systems are faked in unit tests (a recording fake for BIND's tools, a fake DNS transport). The same code is then run against a real `named` in integration tests.
4. **Reviews.** After the dashboard milestone the code went through two review-and-remediation rounds, with every finding tracked by ID and fixed:
   - security findings S1–S11 and B1–B10;
   - correctness findings H1–H2, M3–M8, L9–L14 and C1–C7.
5. **Deploy and measure.** An installer deploys the system on the VM. A scripted test plan (`scripts/measure.sh`) and a LAN-client measurement (`scripts/client_latency.py`) produce the results in §5.

### 3.2 Architecture

```
                 Lab clients (Windows host 192.168.56.1, client VMs)
                                  │  DNS (UDP/TCP 53)
                                  ▼
┌──────────────────────── Ubuntu 24.04 VM · 192.168.56.10 ─────────────────────────┐
│ ┌──────────────────────────── BIND 9 (named) ──────────────────────────────────┐ │
│ │ ACL → response rate limit → RPZ firewall → authoritative zones → cache →    │ │
│ │ forwarders (validated with DNSSEC) ──────────────────────────► Internet     │ │
│ │ lab.local (signed, KSK + ZSK) · 56.168.192.in-addr.arpa · rpz.local         │ │
│ └──────┬──────────────────────────▲────────────────────────▲──────────────────┘ │
│        │ query + rpz log          │ generated files         │ rndc reload/       │
│        ▼ (/var/log/named)         │ (checked, swapped)      │ reconfig/sign      │
│ ┌─────────────┐   ┌───────────────┴─────────────────────────┴───────────────┐   │
│ │ log ingestor│──►│ dnscore: validators · policy · zonefile · bind/ (render, │   │
│ │ (2 s poll)  │   │ sync, dnssec, logs, stats) · services/changes · SQLite   │   │
│ └─────────────┘   └───────────────┬─────────────────────────┬───────────────┘   │
│                         ┌─────────▼────────┐     ┌──────────▼──────────────┐    │
│                         │ dnsctl (terminal)│     │ Flask API + dashboard   │    │
│                         └──────────────────┘     │ waitress :8080 ← nginx  │    │
│                                                  │ HTTPS :443              │    │
└──────────────────────────────────────────────────┴─────────────────────────┴────┘
```

There are three flows.
- **Query path.** BIND does all the DNS work. The ACL decides who may use recursion, and the RPZ rewrites blocked names to NXDOMAIN before recursion. Local zones are answered from signed data, and everything else comes from the cache or the forwarders with DNSSEC validation.
- **Change path.** The dashboard and `dnsctl` call the same change services (`dnscore/services/changes.py`). These validate the change, have BIND check the result, save it, write the audit trail and publish the affected BIND file.
- **Observation path.** A background thread follows BIND's query log, stores each query, marks those the RPZ rewrote as blocked and feeds the dashboard.

### 3.3 Key design decisions

| # | Decision | Why | Alternative rejected |
|---|----------|-----|---------------------|
| D1 | **The database is the source of truth; BIND files are generated** | One consistent model for the GUI, CLI and analytics; history; validation in one place | Editing BIND files directly from the app (fragile, no history) |
| D2 | **Check before commit, atomic swap after** | A change BIND would refuse is never saved; named never sees a half-written file | Write, then reload and hope |
| D3 | **DNSSEC with `dnssec-policy`** | BIND generates keys, signs, re-signs and rolls the ZSK automatically | Manual `dnssec-keygen`/`dnssec-signzone`, which is error-prone and expires silently |
| D4 | **Firewall as a response policy zone** | Standard [13], enforced inside the resolver, applied to every client | A separate filtering proxy |
| D5 | **Analytics from BIND's own log, with honest metrics** | The dashboard shows what BIND actually did; latency and cache rate are reported only where measured | Simulated or estimated numbers |
| D6 | **ML as one more policy source** | Detections become RPZ entries (category `ml`), so BIND enforces them; republishing is throttled to every 30 s | Blocking inside the app (BIND would still answer) |
| D7 | **Security by design for the management plane** | It controls the DNS of the whole network | Relying on the lab network being trusted |
| D8 | **Two response policy zones**: a small zone for administrator rules and ML detections, consulted first, and a large zone for the downloaded feeds | Frequent changes (a rule, an ML detection) rewrite a few lines, not the 25 MB feeds zone; allow rules still override the feeds because BIND consults the rules zone first | One zone for everything, which would re-check about 500,000 lines on every ML detection |

### 3.4 Core algorithms

**A1 – Safe publish** (`dnscore/bind/ops.py`, `sync.py`, `services/changes.py`):

```
change_record(c):
    validate(c)                                  # type for zone kind, TTL 60–604800, MX 0–65535, CNAME rules
    check_conflicts(c)                           # friendlier messages than BIND's
    candidate = render_zone(zone with c applied)
    named-checkzone(candidate) or raise 422      # nothing saved, nothing audited
    in one SQLite transaction: write c, bump SOA serial (YYYYMMDDnn)
    audit("record.create|update|delete")
    install_file(db.<zone>):                     # skipped if text is unchanged
        write <file>.new → named-checkzone → copy live file to .bak → os.replace(.new, file)
    rndc reload <zone> or raise 502              # change is saved; message says BIND did not apply it
```

Configuration changes are checked as a pair. `options.conf` and `zones.conf` are written as candidates, and `named-checkconf` reads them through a temporary top-level include. If BIND rejects them, the previous settings are restored.

**A2 – Policy and RPZ generation** (`dnscore/policy.py`, `bind/render.py`). For a name and each of its parent domains, the first matching rule wins, in this order:
1. names inside our own zones are always allowed;
2. allow rules;
3. administrator block rules;
4. blocklist entries of enabled categories;
5. the ML detector (if its category is on and the score is ≥ threshold).

The two policy zones (D8) apply the same rules, so BIND enforces exactly what the dashboard shows:
- every blocked name gets `name CNAME .` and `*.name CNAME .` (NXDOMAIN for the name and its sub-domains);
- allow rules become `rpz-passthru.` in the rules zone, which BIND consults before the feeds zone;
- names inside a local zone, and feed names whose parent domain is already listed, are left out.

Each zone is rewritten only when the SHA-256 of its entries changes. Its serial is `max(previous + 1, now)`, so it never goes backwards.

**A3 – Log correlation** (`dnscore/bind/logs.py`). BIND logs a query and, separately, the RPZ rewrite that blocked it. The ingestor:
- stores every query line as *allowed*;
- when a blocking rewrite follows, updates the newest matching row (same client, name and type, from 5 s before to 1 s after the rewrite) to *blocked*, with category, source and severity from the policy engine;
- remembers its position as `{inode, offset}` and restarts at 0 after log rotation or truncation;
- reads at most 1 MiB per 2-second poll.

**A4 – ML detector "heuristic-v0"** (`dnscore/ml.py`). This is a logistic score over lexical features of the registrable label:

score = 1 / (1 + e^−z), where z = −3.2 + 1.6·(entropy−2.8)⁺ + 1.2·(length−10)/8 + 2.2·digit-ratio/0.3 + 1.5·(0.30−vowel-ratio)/0.15 + 0.8·(consonant-run−3)/3 + 1.4·keywords + 0.5·sub-domain keywords + 0.6·hyphens + 1.0·high-risk TLD

Each term is clipped to 0–1.5, and there are 19 phishing keywords and 20 high-risk TLDs. Scores of 0.85 and above are *malicious*, and 0.6 to 0.85 *suspicious*. The model's documentation states its limits honestly (§5.6), and a trained model can replace it behind the same interface.

### 3.5 Verification strategy

| Level | What | Where |
|-------|------|-------|
| Unit | Validators, zone-file rendering, policy engine, ML, BIND file rendering, log parsing (real BIND 9.20 captures, plus a sample written in the 9.18 format), statistics | `tests/test_*.py` |
| API and security | Every endpoint, roles, CSRF, sessions, rate limits, headers, bind-mode error mapping (422/502) | `tests/test_api_*.py`, `test_auth.py`, `test_hardening.py`, `test_sessions.py` |
| CLI and deployment | `dnsctl` over the shared core; installer, service files, scripts (`bash -n`, PowerShell parser) | `test_dnsctl.py`, `test_deploy.py` |
| Browser end-to-end | Headless Edge through Playwright: every page, query tester, record and rule changes | `tests/e2e/` |
| Live integration | The same code against a throwaway real `named` (zones, a rejected zone, RPZ, DNSSEC keys, reconfig, statistics) | `tests/integration/` (`pytest -m bind`) |
| System test on the VM | 20 checks from the design's test plan | `scripts/measure.sh` → `docs/results/` |
| LAN client | Latency percentiles per kind of answer | `scripts/client_latency.py` → `docs/results/` |

---

## 4 Implementation and UI design

### 4.1 Environment

| Item | Value |
|------|-------|
| Host | Windows 10, AMD Ryzen 5 3400G, 13.9 GB RAM, VirtualBox 7.1.10 |
| Server VM | Ubuntu 24.04 LTS, 2 vCPU, 4 GB RAM, **BIND 9.18.39** (Ubuntu package), Python 3.12, nginx |
| Network | Adapter 1: NAT (Internet). Adapter 2: host-only `192.168.56.0/24`, server `192.168.56.10` (static) |
| Application | Python 3.12, Flask 3.1, waitress, SQLite, dnspython 2.9; plain JavaScript and CSS, Chart.js (no build step, no external CDN) |

### 4.2 Deployment automation

**`scripts/vm/setup-vm.ps1`** runs on Windows with the VM powered off. It gives the VM 2 vCPUs, adds the host-only adapter and shares the project folder as `/media/sf_sentinel`. Settings already in place are left alone, and `-DryRun` prints the commands without running them.

**`scripts/install.sh`** runs inside the VM as root and is safe to run again; `--dry-run` prints every change instead of making it. It:
1. installs `bind9`, `bind9-utils`, `dnsperf`, `nginx` and Python, first waiting for Ubuntu's automatic updates to release the package lock;
2. gives the host-only adapter `192.168.56.10/24` through NetworkManager or netplan;
3. creates the service user `sentinel` (member of group `bind`) and copies the application to `/opt/sentinel` with root ownership;
4. creates the shared directories (table below);
5. points `named.conf.options` and `named.conf.local` at Sentinel's includes, keeping the originals as `*.orig`;
6. appends an AppArmor rule set for `named`;
7. runs `dnsctl sync --no-reload` and `named-checkconf -z`, restoring the original includes if either fails, then restarts `named`;
8. installs the hardened systemd unit and nginx with a self-signed certificate (`subjectAltName` covers the server's IP);
9. prints the first admin password and runs the test plan.

| Path | Owner / mode | Purpose |
|------|--------------|---------|
| `/etc/bind/sentinel` | sentinel:bind 2750 | generated `options.conf`, `zones.conf` |
| `/var/lib/bind/sentinel` | bind:bind 2775 | zone files written by Sentinel, signed copies written by named |
| `/var/lib/bind/keys` | bind:bind 2770 | DNSSEC keys (named generates them) |
| `/var/log/named` | bind:bind 2750 | query and RPZ log (read by Sentinel through group `bind`) |
| `/opt/sentinel/instance` | sentinel:sentinel 0700 | database, secret key, first-run password |

The **systemd unit** runs the dashboard as `sentinel` with these restrictions:
- `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict` and `ProtectHome`;
- write access only to the instance directory and the two BIND directories it generates;
- an empty capability set;
- `RestrictSUIDSGID`, `LockPersonality` and the kernel-protection options.

**nginx** redirects port 80 to HTTPS and allows TLS 1.2/1.3 only. It proxies to waitress on `127.0.0.1:8080`, which trusts `X-Forwarded-For` only from that proxy.

### 4.3 Generated BIND configuration

Excerpt of `options.conf` as generated on a fresh install (full text in Appendix B):

```
acl "trusted" { 127.0.0.1; ::1; 127.0.0.0/8; 192.168.56.0/24; };
options {
    recursion yes;
    allow-recursion { trusted; };   allow-query-cache { trusted; };
    allow-query { any; };           allow-transfer { none; };
    forwarders { 1.1.1.1; 8.8.8.8; };  forward first;
    dnssec-validation auto;  querylog yes;
    version none;  hostname none;  server-id none;
    rate-limit { responses-per-second 20; window 5; exempt-clients { 127.0.0.1; ::1; }; };
    response-policy { zone "rpz.local"; zone "rpz-feeds.local"; } qname-wait-recurse no min-update-interval 5;
};
statistics-channels { inet 127.0.0.1 port 8053 allow { 127.0.0.1; }; };
```

- **Authoritative answers:** anyone may query our zones (`allow-query any`), but only the lab may recurse or read the cache.
- **Amplification defence:** response rate limiting caps identical answers at 20 per second per client network.
- **Identity hiding:** BIND's version, host name and server ID are hidden.
- **Firewall timing:** `min-update-interval 5` makes firewall changes effective within about 5 seconds instead of BIND's default 60.
- **Config injection:** every value written into these files is re-parsed (`ipaddress`, a strict host-name pattern). A test shows that a forwarder value such as `1.1.1.1; }; include "/etc/shadow` is rejected.

### 4.4 Zones and records

| Name | Type | Value |
|------|------|-------|
| `lab.local` | SOA / NS | `ns1.lab.local. hostmaster.lab.local.` serial `YYYYMMDDnn`, refresh 3600, retry 900, expire 1209600, negative TTL 300 |
| `lab.local` | A · MX · TXT | `192.168.56.10` · `10 mail.lab.local.` · `"v=spf1 mx -all"` |
| `_dmarc` | TXT | `"v=DMARC1; p=quarantine; rua=mailto:admin@lab.local"` |
| `ns1`, `www`, `mail`, `files`, `printer` | A | `.10`, `.20`, `.25`, `.30`, `.40` |
| `www` | AAAA | `fd00:56::20` (unique-local IPv6) |
| `portal` | CNAME | `www.lab.local.` |
| `56.168.192.in-addr.arpa` | PTR | `.10 → ns1` … `.40 → printer`, `.101–.106 → lab-pc-01…06` |

Validation enforces the following before anything reaches BIND:
- record types per zone kind (forward: A, AAAA, CNAME, MX, TXT, NS; reverse: PTR, NS);
- TTL 60–604800 s and MX priority 0–65535;
- TXT at most 1024 printable characters (split into 255-byte strings in the file);
- no CNAME at the apex, and no CNAME next to other data;
- no control characters, which prevents zone-file injection.

The SOA serial follows the date convention of RFC 1912 [19] and never goes backwards.

### 4.5 DNSSEC

`lab.local` uses BIND's `dnssec-policy "sentinel"`:
- a **KSK** with unlimited lifetime and a **ZSK** rolled every 90 days, both ECDSAP256SHA256 (algorithm 13, recommended for signing by RFC 8624 [10]);
- signatures valid for 14 days and refreshed 5 days before they expire;
- `inline-signing yes`, so Sentinel writes the unsigned zone and `named` maintains the signed copy.

The dashboard reads the live state from `named` itself, through DNSKEY and SOA queries with the DO bit. From those it shows the key tags, the signature window and the **DS record** (SHA-256) a parent zone would publish. *Re-sign* runs `rndc sign`. For external names, `dnssec-validation auto` validates against the built-in root trust anchor, which RFC 5011 [11] keeps current.

### 4.6 DNS firewall and ML detector

On the server every category is filled from a **real public feed**, downloaded over HTTPS by the installer, every 6 hours by a systemd timer, and on demand (*Sync Feeds*, `dnsctl blocklist update`). Counts are from the download of 26 October 2026:

| Category | Default severity | Feed | Names |
|----------|------------------|------|------:|
| Advertising | low | StevenBlack Unified Hosts [26] | 74,480 |
| Tracking | low | EasyPrivacy, domain version by Firebog [27] | 41,524 |
| Social Media | low | StevenBlack · social (lab policy) | 3,769 |
| Malware | high | URLhaus, published by malware-filter [28] | 1,448 |
| Phishing | critical | Phishing Army (PhishTank, OpenPhish, CERT.PL and others) [29] | 138,203 |
| Cryptocurrency | medium | NoCoin filter list [30] | 259 |
| Adult Content | medium | StevenBlack · porn (lab policy) | 76,073 |
| Gaming | low | StevenBlack · gambling (lab policy) | 6,711 |
| ML-Detected | high | Sentinel ML detector | live |
| Other | low | administrator rules | — |

The **342,467 names** become a feeds zone of 255,826 names, after dropping sub-domains whose parent is already listed. The zone file is 25 MB. On BIND 9.20 the download took 9.9 s, building the zone 1.8 s and `named-checkzone` 3.2 s.

Feed handling is defensive:
- Downloads are HTTPS only and size-capped.
- Every name is validated, so IP addresses, `localhost`-style and local names never enter BIND.
- A feed that fails, or arrives without any names, leaves its category's previous list in force, and the dashboard says which categories were not updated.
- Demo mode alone keeps a small built-in sample list, labelled DEMO DATA.

Administrators can:
- switch categories on and off;
- add block or allow rules (allow wins, including over feeds);
- tune the ML threshold (0.50–0.99).

Names the ML detector flags in live traffic are added to category `ml`, and the RPZ is republished at most every 30 seconds, so BIND blocks the next lookup.

### 4.7 Log ingestion and analytics

BIND writes both the `queries` and the `rpz` categories to `/var/log/named/queries.log`, rotated at 5 × 50 MB. The ingestor (algorithm A3) stores each query as time, client, name, type, decision, category, source and severity. It parses both BIND 9.18 and 9.20 formats, including views, TSIG, IPv6 and ISO time stamps.

BIND's log has no latency or cache data, so these rows are flagged `measured = 0`. Averages use measured rows only and show "—" when nothing was measured, and the dashboard's cache-hit card reads BIND's own counters from the statistics channel. We chose an honest "unknown" over an invented number.

### 4.8 Management interfaces

**`dnsctl` (terminal):**

```
dnsctl status                              dnsctl dnssec status | sign
dnsctl record list|add|edit|del            dnsctl test NAME [--type T]
dnsctl block add|allow|del|list            dnsctl stats [--range 24h|7d]
dnsctl blocklist list|enable|disable|update   dnsctl logs [--blocked] [--follow]
dnsctl check                               dnsctl sync [--no-reload]
```

The wrapper runs the tool as the `sentinel` user through `sudo`, and changes are audited as `cli:<login user>`. Exit codes are 0 for success, 1 for invalid input or not found, and 2 when BIND refused or did not apply a change.

**Web dashboard (HTTPS).** It has nine pages:

| Page | Purpose |
|------|---------|
| Dashboard | Live stat cards, recent threats, top blocked categories, system status (DNS engine, ML, feeds, DNSSEC), 24-hour traffic chart |
| Policies | Category switches, custom allow/block rules, ML threshold |
| Analytics | 24 h / 7 d traffic, record types, detection sources, blocks by category, latency and cache, top domains and clients |
| Threats | Searchable, filterable, paginated log of blocked queries with one-click *Unblock* |
| Domains | Records of both zones, add/edit/delete, generated zone-file view |
| Query Tester | Resolves any name and explains the answer: who answered (local zone, RPZ, BIND), RCODE, DNSSEC, ML risk |
| Users | Admin/viewer accounts, password change, login activity, audit trail |
| Settings | Forwarders, ACL, retention, client anonymisation, rate limit, DNSSEC keys and DS record |
| Help | Quick start, FAQ, keyboard shortcuts, record-type and `dnsctl` reference |

![Dashboard](report/img/dashboard.png)
*Figure 1 – Dashboard (screenshots taken in demo mode, marked **DEMO DATA** in the footer).*

![Query tester](report/img/query-blocked.png)
*Figure 2 – Query Tester explaining a block: answered by the policy zone with NXDOMAIN, matched list and category, ML risk factors.*

The UI follows five design principles:
- **One visual language for meaning.** Red means blocked or critical, amber suspicious, green allowed or healthy, and blue informational, used consistently in cards, badges and charts.
- **Explain, don't just state.** Every block shows its source (Threat Intel, Policy Rule or ML Detector), category, severity and, for ML, the reasons.
- **Safety in the UI.** Changes are role-checked, validated inline with field-level errors, and refused with BIND's message when BIND would not accept them.
- **Honesty.** Demo data is labelled, unknown values show "—", and the help and settings texts describe exactly what the server does (a test keeps them accurate).
- **Usability.** Live refresh, search and filters, keyboard shortcuts (`[` toggles the sidebar, `/` focuses search), copyable DS record, and responsive layout. All assets are local, so the dashboard works offline.

![Analytics](report/img/analytics.png)
*Figure 3 – Analytics.*

![Domains](report/img/domains.png)
*Figure 4 – Domains (records of `lab.local`).*

### 4.9 Security of the management plane

| Control | Implementation |
|---------|----------------|
| Passwords | scrypt (N = 2¹⁵, r = 8, p = 1); 10–128 characters, not a common password, must not contain the user name; at most 4 hashes at once (otherwise HTTP 503) |
| Login protection | 5 attempts per IP and user name and 30 per IP in 5 minutes, counted *before* hashing; equal timing for unknown users |
| Sessions | Server-side; the cookie holds a random token and the database only its SHA-256; 8 h absolute and 2 h idle lifetime; new session on login; password change revokes other sessions |
| CSRF and headers | Synchronizer token on every write; strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, `no-store`, HSTS over HTTPS |
| Authorisation | Admin and viewer roles checked on every endpoint; first-run password must be changed before any write |
| Accountability | Audit trail of every change (record, rule, category, ML, settings, DNSSEC, users), lockouts and logouts; login history |
| Input | Validation at the boundary, request bodies ≤ 64 KiB, safe redirects, parameterised SQL, log-forging prevention |
| Transport and host | TLS via nginx; the app listens on loopback only and refuses plain HTTP on a network address; least-privilege user, systemd sandbox, AppArmor |

### 4.10 Code base

| Part | Files | Lines |
|------|------:|------:|
| Core library `dnscore/` (of which BIND integration `bind/`) | 38 (7) | 3,999 (869) |
| Web application `web/` (Python) | 13 | 1,168 |
| CLI `cli/` | 2 | 452 |
| Front end: JavaScript / CSS / HTML templates | 14 / 4 / 13 | 2,173 / 1,075 / 838 |
| Deployment scripts (shell, PowerShell, Python) | 5 | 810 |
| Tests | 29 | 3,938 |

---

## 5 Results, analysis and discussion

> **Note.** §5.1–§5.4 were measured on 25–26 October 2026, before the starter blocklist was replaced by the real
> feeds (§4.6), so their firewall checks use that list's name `phishing-bank.net`. After the update, `measure.sh` and
> `client_latency.py` test `amiprotected.it` instead, a harmless domain the Phishing Army feed lists on purpose so that
> filters can be checked.

### 5.1 System test on the VM (`scripts/measure.sh`)

These checks ran inside the VM against BIND 9.18.39; raw outputs are in `docs/results/raw-20261025-1932/`.

| Test | Observed | Result |
|------|----------|:---:|
| A `www.lab.local` | `192.168.56.20` | PASS |
| AAAA `www.lab.local` | `fd00:56::20` | PASS |
| CNAME `portal.lab.local` | `www.lab.local.` | PASS |
| MX `lab.local` | `10 mail.lab.local.` | PASS |
| TXT `lab.local` (SPF) | `"v=spf1 mx -all"` | PASS |
| NS `lab.local` | `ns1.lab.local.` | PASS |
| SOA `lab.local` | `ns1.lab.local. hostmaster.lab.local. 2026102505 …` | PASS |
| PTR `192.168.56.20` | `www.lab.local.` | PASS |
| Answer on the LAN address | `192.168.56.20` via `@192.168.56.10` | PASS |
| `lab.local` signed | RRSIG over SOA present | PASS |
| Separate KSK and ZSK | 1 key with flags 257, 1 with flags 256 | PASS |
| External answer validated | `isc.org` with the `ad` flag | PASS |
| Blocked name | `phishing-bank.net` → NXDOMAIN | PASS |
| Block logged by BIND | `rpz QNAME NXDOMAIN rewrite phishing-bank.net/A/IN via phishing-bank.net.rpz.local` | PASS |
| Allowed external name | `example.com` → NOERROR | PASS |
| Recursion outside the ACL | REFUSED from the NAT address | PASS |
| Cache benefit | first query **169 ms → repeat 0 ms** | PASS |
| Load test | **1,190.6 q/s**, 0 % lost (details in §5.3) | PASS |
| Dashboard over HTTPS | HTTP 200 | PASS |
| `dnsctl check` | configuration and zones OK | PASS |

**20 of 20 checks passed.** From the Windows host, a second independent check queried the same server with dnspython. All **14 of 14** passed: every record type, both DNSKEYs and RRSIGs, NXDOMAIN for the blocked name, recursion and the AD flag.

### 5.2 Latency seen by a LAN client

`scripts/client_latency.py` ran on the Windows host with 300 rounds of six query kinds after one warm-up round. A 60 ms pause between rounds kept each name below the rate limit.

| Query | Expected | OK | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |
|-------|----------|---:|---:|---:|---:|---:|
| Authoritative A `www.lab.local` | NOERROR | 300/300 | 2.8 | 5.7 | 7.6 | 7.7 |
| Authoritative MX `lab.local` | NOERROR | 300/300 | 2.9 | 5.7 | 7.1 | 7.3 |
| Reverse PTR | NOERROR | 300/300 | 2.8 | 5.5 | 7.3 | 34.7 |
| Recursive, from cache `example.com` | NOERROR | 300/300 | 2.6 | 5.2 | 5.9 | 9.2 |
| Recursive, DNSSEC-validated `isc.org` | NOERROR | 300/300 | 2.8 | 6.1 | 7.1 | 9.8 |
| Blocked by RPZ `phishing-bank.net` | NXDOMAIN | 300/300 | 2.7 | 5.9 | 8.3 | 10.8 |
| **All 1,800 queries** | | **1,800** | **2.8** | **5.7** | | **34.7** |

**Analysis:**
- All six kinds of answer cost the same (about 3 ms median), which is the round trip through the virtual network and the VM.
- Blocking adds no measurable cost. The RPZ answers before recursion (`qname-wait-recurse no`), and its median of 2.7 ms equals that of local answers.
- Validated, cached external answers (`isc.org`) cost nothing extra once cached. Validation happens once, when the answer first enters the cache.

### 5.3 Cache benefit and throughput

**Cache:** the first lookup of a new name took **169 ms** (forwarders plus validation), and the repeat took **0 ms**. Repeat lookups never leave the server, which is the main performance and bandwidth benefit of a local resolver (§6.8).

**Throughput (`dnsperf`, 10 s, 4 clients, capped at 2,000 q/s, run inside the VM):**

| Metric | Value |
|--------|-------|
| Queries sent / completed / lost | 14,505 / 14,505 / 0 (0.00 %) |
| Queries per second | 1,190.6 |
| Response codes | NOERROR 87.5 %, NXDOMAIN 12.5 % (the blocked name was 1 of the 8 query lines) |
| Latency | average 37.7 ms, minimum 0.05 ms, maximum 2.46 s, standard deviation 0.20 s |

No query was lost, but the server did not reach the 2,000 q/s cap, and the latency tail is long: a 2.46 s maximum and a 12.2 s run for a 10 s test. We found two reasons:
- **The load generator and the server share the VM's two vCPUs.** Every query is also written to the query log and parsed by the ingestor, which inserts a database row per query.
- **The host was the bottleneck.** VirtualBox's own log shows it ran in *"snail execution mode"* through Hyper-V, because WSL2 was enabled on the host. The host also had only about 1 GB of free RAM. In this mode the guest stalls during heavy I/O; we observed a stall of about three minutes right after installation.

The throughput figure is therefore a conservative lower bound for this hardware, not a limit of the design (§5.6).

### 5.4 Security behaviour

| Behaviour | Evidence |
|-----------|----------|
| Recursion only for the lab | `dig` from the VM's NAT address → **REFUSED**; the Windows host (`192.168.56.1`, inside the ACL) resolves `example.com` |
| Authentic local answers | Every `lab.local` answer carries an RRSIG; KSK (257) and ZSK (256) are published; the DS record is shown in Settings |
| Validated external answers | `isc.org` returns the **AD** flag, both inside the VM and from the LAN client |
| Firewall enforced by BIND | `phishing-bank.net` → NXDOMAIN, and BIND logs the RPZ rewrite that the dashboard turns into a threat entry |
| Bad changes refused before saving | Live test against `named`: a zone `named-checkzone` rejects is never saved (HTTP 422, nothing in the database or audit log) |
| Rate limiting (anti-amplification) | **Controlled experiment, below** |

**Rate-limiting experiment.** Without a pause, the LAN client asks for each name about 50 times a second.
- **Unpaced run:** 10 of 1,800 queries (0.56 %) got *no answer*. There were no wrong answers, and every answer that did arrive came within 20 ms. The losses hit local and recursive names alike but **none of the 300 RPZ-blocked queries**.
- **Hypotheses:** either BIND's response rate limiting (20 identical answers per second per client network) withheld the answers, or the VM stalled.
- **Paced run:** with a 60 ms pause, about 12 queries per second per name, all **1,800 of 1,800** were answered.

So the losses were rate limiting doing its job. It also explains the RPZ result: BIND is meant to skip rate limiting for queries that match a response policy zone [22], and none of the 300 blocked queries lost an answer. Losses stay low even unpaced because each dropped answer makes our sequential client wait 2 s while the limit's budget refills. Real clients cache answers and never repeat one name 50 times a second. An attacker spoofing a victim's address, however, is limited exactly this way.

### 5.5 Software quality

| Measure | Result |
|---------|--------|
| Automated tests | 338 test functions (430+ cases with parametrisation) in unit, API, CLI, deployment and browser end-to-end suites |
| Coverage | **97 %** of 3,524 statements (`dnscore`, `web`, `cli`, `scripts`); the course target is 80 % |
| Live BIND integration | 7 of 7 against a real `named` 9.20 |
| Browser end-to-end | 6 of 6 (headless Edge), including a regression test for an out-of-order Query Tester result |
| Static checks | `bash -n` on the shell scripts and the PowerShell parser on the VM script (in the test suite) |

During this final phase the tests caught three real defects, each first reproduced by a failing test:
1. a re-run of the installer would have handed the database to root;
2. the Query Tester could show a late, older answer instead of the newest;
3. help texts still described the BIND integration as "planned".

### 5.6 Discussion

**Objectives versus results**

| Objective | Status | Evidence |
|-----------|--------|----------|
| O1 Zones and record types | met | §5.1, 8 record checks plus the LAN answer |
| O2 DNSSEC signing and validation | met | separate KSK/ZSK, RRSIGs, DS, AD flag |
| O3 Restricted, protected recursion | met | REFUSED outside the ACL; rate-limiting experiment |
| O4 DNS firewall with categories, rules and ML | met | RPZ blocks enforced by BIND; ML entries become RPZ entries |
| O5 Safe GUI and CLI management | met | check-before-commit, atomic swap, audit, roles |
| O6 Observability from BIND | met | ingestion of BIND's log, statistics channel, honest metrics |
| O7 Reproducible deployment and measured tests | met | one-command installer, 20/20 test plan, client measurements |

**Trade-offs we chose deliberately:**
- **Rate limiting vs availability.** It can withhold answers from a client that repeats one name more than 20 times a second. We kept the default (configurable 1–1000) because legitimate clients cache answers.
- **Logging vs privacy.** We keep 7 days by default and let administrators anonymise clients. Login history keeps full addresses for 30 days, because it exists to investigate attacks on accounts. The audit trail is kept, because accountability needs it.
- **Blocking vs false positives.** Allow rules win, categories are optional, and the ML threshold (0.85) is conservative.
- **`forward first`.** Using forwarders keeps answers fast and cached. If they fail, BIND resolves from the root itself.

**Limitations and threats to validity:**
- **Hardware.** Performance was measured on a VM running in VirtualBox's degraded Hyper-V mode with little free host RAM, and `dnsperf` shared the VM with the server. Throughput is a lower bound.
- **Single server.** There is no secondary, so availability depends on one VM.
- **The ML model is a heuristic.** Its weights were set by inspection, not trained or evaluated on a labelled dataset, so its precision and recall are unknown.
- **Third-party feeds.** The firewall trusts the published lists. A false positive in a feed blocks a legitimate site until an allow rule is added, and the lab-policy categories (social media, gaming) block popular sites by design.
- **Self-signed certificate.** Browsers warn once. A lab CA or ACME certificate would remove the warning.
- **`lab.local`.** `.local` is reserved for multicast DNS (RFC 6762). We kept the name the lab uses; the zone name is a setting.
- **No chain of trust for `lab.local`.** It has no public parent, so the DS record cannot be published. External validators need a configured trust anchor for it.
- **Screenshots.** They were taken in demo mode with simulated traffic and are labelled as such; the live VM dashboard looks the same with real data.

---

## 6 Attainment of engineering principles (PO / KP / CEP / CEA)

### 6.1 Course outcome and mapping

The course outline assigns the lab project (40 marks) to **CO3**: *"Able to design and develop a course project that can have a positive impact on the environment or society."* It maps CO3 to:
- **POs:** PO3 and PO9 (the justification text also names PO7);
- **learning domains:** C4, A4, P4;
- **knowledge profile:** K5;
- **complex-engineering-problem attribute:** EP5;
- **complex-engineering-activity attributes:** EA1, EA2, EA4.

The sections below give the evidence for each, followed by the standards, ethics and sustainability aspects the rubric asks for.

### 6.2 Programme outcomes

| PO | Evidence in this project |
|----|--------------------------|
| **PO3 Design and development of solutions** | A complete solution to a specified need (Project #4) designed under explicit constraints: security, privacy, availability, cost. Architecture and decisions D1–D7 (§3.3) with rejected alternatives; algorithms A1–A4; safety designed in (check before commit, atomic swap, rollback in the installer); public safety and society considered (§6.7) |
| **PO9 Individual work and teamwork** | Work split into milestones and components with owners (§7.1); interfaces fixed in a shared contract (`BIND_INTEGRATION.md`) so members could work in parallel; reviews of each other's work tracked by finding ID |
| **PO7 Environment and sustainability** | Caching and filtering reduce network traffic; small VM footprint; zero-licence open-source stack; maintainable, tested, documented system (§6.8) |
| PO1 Engineering knowledge | DNS, DNSSEC and OS knowledge applied (§4) |
| PO2 Problem analysis | Problem decomposed into objectives O1–O7, gap and risk analysis (§2) |
| PO4 Investigation | Controlled experiments: the rate-limiting hypothesis tested by pacing (§5.4); stalls traced to the VirtualBox execution mode (§5.3) |
| PO5 Modern tool usage | BIND 9, `dnsperf`, `dig`, dnspython, pytest/coverage, Playwright, systemd, AppArmor, VirtualBox automation |
| PO6 The engineer and society | Network-wide protection from phishing and malware; transparency about what is blocked |
| PO8 Ethics | Privacy by design, honest metrics and labelling, responsible blocking (§6.7) |
| PO10 Communication | Design and contract documents, deployment guide, demo script, this report and the slides |
| PO11 Project management | Milestone plan, risk register (§2.6), tracked review findings (§7) |
| PO12 Life-long learning | DNSSEC operations, BIND internals and web security were learned from primary sources (RFCs, BIND ARM, OWASP) during the project |

### 6.3 Knowledge profile

| K | Evidence |
|---|----------|
| **K5 Engineering design** (mapped to CO3) | Design of the management plane around a standard engine; the source-of-truth and generated-files pattern; failure-safe change pipeline; layered security; test-driven design |
| K3 Engineering fundamentals | Client–server protocols, caching, concurrency (background threads, locks, rate limiters), OS processes and permissions |
| K4 Specialist knowledge | DNS zone semantics, DNSSEC key roles and timing, RPZ, response rate limiting, systemd and AppArmor |
| K6 Technology | BIND 9, Linux (Ubuntu), Python/Flask, SQLite, nginx/TLS, VirtualBox |
| K7 Society | Privacy of browsing data, legitimacy of filtering, security of shared infrastructure |
| K8 Research | Standards and manuals used as primary sources; experiments designed to test hypotheses (§5.4) |

### 6.4 Complex engineering problem attributes

| Attribute (course definition) | Evidence |
|-------------------------------|----------|
| **EP1** Depth of knowledge required | Correct DNSSEC operation needs key roles (KSK and ZSK, flags 257/256), signature validity and refresh, DS digests and trust anchors. RPZ and RRL semantics come from BIND's manual. Making BIND, nginx and the app cooperate needs Linux permission design (setgid directories, group `bind`) and sandboxing |
| **EP2** Range of conflicting requirements | Security vs availability (rate limiting, §5.4); filtering vs false positives (allow rules win); analytics vs privacy (retention, anonymisation); usability vs safety (validation before commit) |
| **EP3** No obvious solution, abstract thinking | No existing tool keeps a database and BIND consistent with pre-commit checks. We designed the check-before-commit and atomic-swap pipeline, the correlation of separate query and RPZ log lines (5-second window), and a `measured` flag so statistics never invent latency |
| **EP4** Familiarity of issues | Problems not covered by routine practice (§7.4): RPZ update batching (60 s), AppArmor confinement, apt locks on a freshly booted VM, VirtualBox "snail mode" under Hyper-V, rate-limiting effects in measurements |
| **EP5** Social implications: accountability, authenticity, security (the attribute mapped to CO3) | **Accountability:** every change audited with who, what and when, including CLI changes, plus login history and lockouts. **Authenticity:** DNSSEC signatures on our zone and validation of external answers. **Security:** filtering protects every lab device; the server cannot be abused for amplification. **Trade-offs:** blocking choices are explained to users, are reversible and are logged |
| **EP7** Interdependence | DNS answers depend on BIND, the generated files, OS permissions, AppArmor, the network and the chain of trust. A settings change is valid only if `named-checkconf` accepts both generated files together, and the dashboard's numbers depend on BIND's log format and statistics channel |

### 6.5 Complex engineering activities

| Attribute | Evidence |
|-----------|----------|
| **EA1** Range of resources | Hardware (a host PC with a VM and two virtual networks), several software systems (BIND, Ubuntu, nginx, SQLite, Python), external data (blocklists, root trust anchor), standards and manuals, and test tooling (`dnsperf`, Playwright). Results are communicated through a dashboard for administrators, a CLI for operators, documents for developers and this report for assessors |
| **EA2** Level of interaction | Resolving conflicts between components: e.g. making `named` and the dashboard share files safely (owners, modes, AppArmor), keeping RPZ timing and dashboard expectations consistent (min-update-interval), reconciling BIND's log format with the analytics model |
| **EA4** Consequences for society and the environment | DNS is shared infrastructure: an outage disconnects everyone, a bad block denies access, and a leaked log exposes behaviour. The design limits each risk (§2.6), and the system reduces exposure to phishing and malware for every user on the network |

### 6.6 Engineering standards applied

| Standard | Application |
|----------|-------------|
| RFC 1034 / 1035 [1, 2], RFC 2181 [3] | Zone structure, record types, SOA, TTLs, CNAME rules (no CNAME at the apex or next to other data) |
| RFC 1912 [19] | SOA timers and date-based serial numbers |
| RFC 2308 | Negative caching (SOA minimum / negative TTL 300 s) |
| RFC 3596 | AAAA records |
| RFC 4033 / 4034 / 4035 [4–6], RFC 9364 [9] | DNSSEC signing and validation, DNSKEY flags, RRSIG, DS |
| RFC 8624 [10] | Algorithm choice: ECDSAP256SHA256 (13) |
| RFC 5011 [11] | Automatic root trust-anchor maintenance (`dnssec-validation auto`) |
| RFC 6781 [7] | Operational practice: separate KSK/ZSK, ZSK rollover, signature validity and refresh |
| RFC 6891 [8] | EDNS(0), needed for DNSSEC-sized answers (TCP fallback on truncation) |
| RFC 7208, RFC 7489 | SPF and DMARC TXT records in the zone |
| DNS Response Policy Zones [13] | Firewall encoding (`CNAME .`, `rpz-passthru.`) |
| NIST SP 800-81-2 [12] | Secure DNS deployment: restricted recursion, no zone transfers, hidden version, DNSSEC |
| RFC 8446 / TLS 1.2 | Dashboard transport (nginx: TLS 1.2 and 1.3 only) |
| OWASP Top 10 [14], OWASP ASVS [20] | Web controls: authentication, sessions, CSRF, CSP, access control, input validation, logging |
| PEP 8, conventional Linux layout | Code style; `/etc`, `/var/lib`, `/var/log`, `/opt` conventions; systemd unit hardening |

### 6.7 Ethics

**Privacy by design.** Query logs reveal what people do online, so we limited them in several ways:
- **Minimal content.** The log stores only time, client, name, type and decision, never the content of the answer.
- **Retention.** Rows are deleted after **7 days** by default (configurable 1–90).
- **Anonymisation.** Administrators can store client addresses truncated to /24 (IPv4) or /48 (IPv6).
- **Access.** Logs sit behind authentication over HTTPS. Login history and the audit trail are visible to administrators only.
- **On disk.** The database lives in a private directory (mode 0700).
- **Documented exceptions.** Login history keeps full addresses for 30 days to investigate attacks on accounts, and the audit trail is kept for accountability.

**Honesty and transparency.** We report only what we measured:
- Simulated traffic is always marked **DEMO DATA**.
- Values BIND does not provide are shown as "—", not estimated.
- The Query Tester explains *why* a name was blocked: list, rule or ML, with the ML's reasons.
- Bind-mode errors say exactly what happened ("saved, but BIND did not apply it").
- This report states the limits of the measurements and of the ML model (§5.6).

**Responsible filtering.** Blocking can deny legitimate access, so:
- allow rules override every block source;
- categories that express policy (social media, adult content, gaming) are labelled as *lab policy* and can be switched off;
- every block is logged with its reason, and *Unblock* is one click.

Users of a filtered network should be told so in the lab's acceptable-use notice.

**Professional codes.** The ACM Code of Ethics [15] asks computing professionals to *respect privacy* (1.6) and to *design and implement systems that are robustly and usably secure* (2.9). The privacy controls and the hardening in §4.9 follow these two principles. The project is for a lab network and does not intercept or store traffic content.

### 6.8 Sustainability

- **Environmental:**
  - Every cache hit avoids an Internet round trip (169 ms → 0 ms, §5.3), and blocked advertising and tracking domains are never downloaded.
  - Both reduce traffic and therefore energy along the path.
  - The server needs only a small VM, and the dashboard is static assets plus a small API, with no heavy client framework or external CDN.
- **Economic:**
  - Zero licence cost and commodity hardware.
  - Open standards (DNS, DNSSEC, RPZ) avoid lock-in: any RPZ-capable resolver can enforce the generated policy zone.
- **Social:**
  - Every lab device is protected from phishing and malware, with no software installed on it.
  - Administrators without BIND expertise can run DNS safely, and the system is a teaching tool for DNS and DNSSEC.
- **Technical (maintainability):**
  - 97 % test coverage and live integration tests make changes safe.
  - Documented interfaces, a one-command installer, Ubuntu's long-term-support BIND package and no build step for the front end keep the system easy to maintain.

---

## 7 Project management and teamwork

### 7.1 Team and responsibilities

| Member | Main responsibility | Also contributed |
|--------|---------------------|------------------|
| _[Name – ID]_ | BIND, zones, DNSSEC, RPZ, VM deployment | measurements |
| _[Name – ID]_ | Core library, change services, `dnsctl` | tests |
| _[Name – ID]_ | Web dashboard and UI design | browser tests, screenshots |
| _[Name – ID]_ | Testing, measurements, documentation | report, slides |

*(Fill in the actual team members and adjust the split.)*

### 7.2 Plan and progress

| # | Milestone | Output | Status |
|---|-----------|--------|--------|
| 1 | VM and BIND basic resolver | clients resolve Internet names | done (`setup-vm.ps1`, `install.sh`) |
| 2 | Zones and all record types | `lab.local` and its reverse zone | done |
| 3 | DNSSEC | signed zone, validation shown | done |
| 4 | RPZ firewall and logging | blocking and logs | done |
| 5 | Core library and `dnsctl` | full CLI management | done |
| 6 | Web dashboard | all pages on real data | done |
| 7 | Tests and measurements | results tables | done (`docs/results/`) |
| 8 | Report, slides and demo rehearsal | final submission | this document, slides, `docs/DEMO.md` |

### 7.3 Working practices

- **Documents as contracts.** `DESIGN.md` covers the architecture and test plan. `BIND_INTEGRATION.md` fixes the interfaces, so components could be built and tested in parallel against fakes. `DEPLOY.md` and `DEMO.md` are the operator and presenter guides.
- **Definition of done:** a failing test first, then code, then review, then the full suite green with coverage at or above 80 %.
- **Review findings** were tracked by ID (S1–S11, B1–B10, H1–H2, M3–M8, L9–L14, C1–C7) and closed one by one.
- **Automation:** VM setup, installation, the test plan and measurements are scripts, so anyone in the team can reproduce every result.

### 7.4 Problems encountered and how we solved them

| Problem | Root cause | Solution | Lesson |
|---------|------------|----------|--------|
| A new block rule took up to a minute to work | BIND batches RPZ updates (`min-update-interval` default 60 s) | Set it to 5 s; the live test waits for the zone serial and the log line | Read the manual's defaults, not just the syntax |
| A throwaway `named` in tests wrote no query log | `named -g` forces logging to stderr | Run it with `-f` | Test tooling needs the same configuration as production |
| BIND's log has no latency or cache data | Text log format | `measured` flag; averages over measured rows; BIND's own cache ratio from the statistics channel | Prefer "unknown" to an invented number |
| A re-run of the installer would break the service | Recursive `chown` also changed the database's owner | Copy with ownership and mode set by `rsync`; regression test | Idempotent scripts must be tested for the second run |
| The installer failed on a freshly booted VM | Automatic updates held apt's lock | Wait for the lock, plus `DPkg::Lock::Timeout` | The first boot of a desktop VM is not idle |
| The VM froze for minutes during installation | VirtualBox ran in "snail mode" on Hyper-V (WSL2 enabled); low host RAM | Identified from `VBox.log`; documented; recommendation for the demo | Check the platform before blaming the software |
| 0.56 % of LAN queries got no answer | Hypothesis: rate limiting or VM stalls | Controlled experiment (paced vs unpaced); rate limiting confirmed and explained | Turn surprises into experiments |
| The Query Tester sometimes showed the wrong result | A late, older response overwrote the newest one | Ignore answers to superseded queries; browser regression test | Asynchronous UIs need ordering guarantees |
| Help text still called `dnsctl` "planned" | Documentation drift | Fixed; a test keeps the texts accurate | Treat user-facing text as code |

---

## 8 Conclusion and future work

We delivered a working DNS server for the lab network that meets the project brief and goes beyond it:
- authoritative zones with every common record type and reverse lookups;
- DNSSEC signing with separate, automatically managed keys, and validation of external answers;
- recursion restricted to the lab and protected by rate limiting;
- a DNS firewall enforced by BIND itself.

The Sentinel management layer makes the server safe to operate. Every change from the dashboard or the terminal is validated by BIND before it is saved and applied atomically, and BIND's own logs drive honest analytics. The system is deployed with one command and verified by a 20-check test plan, LAN-client measurements and 400+ automated tests at 97 % coverage.

**Future work:**
1. Train and evaluate a real ML model on labelled benign and DGA/phishing datasets (precision, recall, false-positive rate), behind the existing interface.
2. Verify feed integrity (e.g. signed lists, or two independent sources agreeing) before a feed is enforced.
3. Add a secondary DNS server (zone transfers secured with TSIG) for availability (RFC 2182).
4. Offer DNS-over-TLS / DNS-over-HTTPS to clients (RFC 7858 / RFC 8484).
5. Issue certificates from a lab CA to remove the browser warning.
6. Repeat the throughput measurement on a host without Hyper-V, with the load generator on a separate machine.

---

## References

1. P. Mockapetris, *Domain Names – Concepts and Facilities*, RFC 1034, IETF, 1987.
2. P. Mockapetris, *Domain Names – Implementation and Specification*, RFC 1035, IETF, 1987.
3. R. Elz, R. Bush, *Clarifications to the DNS Specification*, RFC 2181, IETF, 1997.
4. R. Arends et al., *DNS Security Introduction and Requirements*, RFC 4033, IETF, 2005.
5. R. Arends et al., *Resource Records for the DNS Security Extensions*, RFC 4034, IETF, 2005.
6. R. Arends et al., *Protocol Modifications for the DNS Security Extensions*, RFC 4035, IETF, 2005.
7. O. Kolkman, W. Mekking, R. Gieben, *DNSSEC Operational Practices, Version 2*, RFC 6781, IETF, 2012.
8. J. Damas, M. Graff, P. Vixie, *Extension Mechanisms for DNS (EDNS(0))*, RFC 6891, IETF, 2013.
9. P. Hoffman, *DNS Security Extensions (DNSSEC)*, RFC 9364 (BCP 237), IETF, 2023.
10. P. Wouters, O. Sury, *Algorithm Implementation Requirements and Usage Guidance for DNSSEC*, RFC 8624, IETF, 2019.
11. M. StJohns, *Automated Updates of DNS Security (DNSSEC) Trust Anchors*, RFC 5011, IETF, 2007.
12. R. Chandramouli, S. Rose, *Secure Domain Name System (DNS) Deployment Guide*, NIST SP 800-81-2, 2013.
13. P. Vixie, V. Schryver, *DNS Response Policy Zones (RPZ)*, IETF Internet-Draft draft-vixie-dnsop-dns-rpz.
14. OWASP Foundation, *OWASP Top 10:2021*.
15. ACM, *ACM Code of Ethics and Professional Conduct*, 2018.
16. CERT/CC, *Vulnerability Note VU#800113: Multiple DNS implementations vulnerable to cache poisoning*, 2008.
17. US-CERT, *Alert TA13-088A: DNS Amplification Attacks*, 2013.
18. Internet Systems Consortium, *BIND 9 Administrator Reference Manual* (dnssec-policy, response policy zones, rate limiting, statistics channels), bind9.readthedocs.io.
19. D. Barr, *Common DNS Operational and Configuration Errors*, RFC 1912, IETF, 1996.
20. OWASP Foundation, *Application Security Verification Standard (ASVS)*.
21. Daffodil International University, *CSE 324 Lab Course Outline* (CO–PO, KP, CEP, CEA mapping) and *Lab Project Assessment Rubric*.
22. Internet Systems Consortium, BIND 9 issue #364, *RPZ ignored when RRL enabled* (expected behaviour: RRL is skipped for queries that match RPZ), gitlab.isc.org/isc-projects/bind9/issues/364.
23. NLnet Labs, *Unbound documentation: Response Policy Zones* (RPZ since 1.10.0, full trigger support since 1.14.0), unbound.docs.nlnetlabs.nl.
24. Technitium, *Technitium DNS Server v8 release notes* (DNSSEC validation, hosting DNSSEC-signed primary and secondary zones), blog.technitium.com, March 2022.
25. ICANN reserves `.internal` for private use at the DNS level, The Register, 8 August 2024.
26. S. Black, *Unified hosts file with base extensions*, github.com/StevenBlack/hosts.
27. The Firebog, *EasyPrivacy (domains)*, v.firebog.net/hosts/Easyprivacy.txt.
28. abuse.ch URLhaus, republished as hosts by the malware-filter project, malware-filter.gitlab.io.
29. Phishing Army, *Community phishing domain blocklist*, phishing.army.
30. hoshsadiq, *NoCoin adblock list (hosts)*, github.com/hoshsadiq/adblock-nocoin-list.

---

## Appendix A – Reproducing the results

```powershell
# Windows host (VM powered off)
powershell -ExecutionPolicy Bypass -File scripts\vm\setup-vm.ps1 -Start
```
```bash
# inside the VM
sudo bash /media/sf_sentinel/scripts/install.sh          # installs, configures, runs the test plan
sudo bash /opt/sentinel/scripts/measure.sh               # test plan again → docs/results/
```
```powershell
# Windows host, project folder
python scripts/client_latency.py --rounds 300 --pause 0.06   # LAN-client latency → docs/results/
python -m pytest --cov=dnscore --cov=web --cov=cli --cov=scripts
```
```bash
# Linux with BIND 9, as root: live integration tests against a throwaway named
python -m pytest -m bind tests/integration
```

## Appendix B – Generated configuration (fresh install)

**`/etc/bind/sentinel/zones.conf`**

```
dnssec-policy "sentinel" {
    keys {
        ksk lifetime unlimited algorithm ecdsap256sha256;
        zsk lifetime P90D algorithm ecdsap256sha256;
    };
    signatures-refresh P5D;
    signatures-validity P14D;
    signatures-validity-dnskey P14D;
};

zone "lab.local" {
    type primary;
    file "/var/lib/bind/sentinel/db.lab.local";
    dnssec-policy "sentinel";
    inline-signing yes;
    key-directory "/var/lib/bind/keys";
    allow-transfer { none; };
};

zone "56.168.192.in-addr.arpa" {
    type primary;
    file "/var/lib/bind/sentinel/db.56.168.192.in-addr.arpa";
    allow-transfer { none; };
};

zone "rpz.local" {
    type primary;
    file "/var/lib/bind/sentinel/db.rpz.local";
    allow-query { localhost; };
    allow-transfer { none; };
};
```

**`/var/lib/bind/sentinel/db.lab.local`**

```
$ORIGIN lab.local.
$TTL 3600
@                               IN  SOA    ns1.lab.local. hostmaster.lab.local. (
                                        2026102601  ; serial
                                        3600        ; refresh
                                        900         ; retry
                                        1209600     ; expire
                                        300         ; negative cache TTL
                                        )
@                       3600    IN  NS     ns1.lab.local.
@                       3600    IN  A      192.168.56.10
@                       3600    IN  MX     10 mail.lab.local.
@                       3600    IN  TXT    "v=spf1 mx -all"
_dmarc                  3600    IN  TXT    "v=DMARC1; p=quarantine; rua=mailto:admin@lab.local"
files                   3600    IN  A      192.168.56.30
mail                    3600    IN  A      192.168.56.25
ns1                     3600    IN  A      192.168.56.10
portal                  3600    IN  CNAME  www.lab.local.
printer                 3600    IN  A      192.168.56.40
www                     3600    IN  A      192.168.56.20
www                     3600    IN  AAAA   fd00:56::20
```

**`/var/lib/bind/sentinel/db.rpz-feeds.local`** (first lines; the rules zone `db.rpz.local` has the same layout,
holding the administrator rules, `rpz-passthru.` allow entries and ML detections)

```
$TTL 300
@ IN SOA ns1.lab.local. hostmaster.lab.local. <serial> 3600 900 1209600 300
@ IN NS localhost.
; 255826 blocked names, 0 allow rules
…
amiprotected.it                          CNAME .
*.amiprotected.it                        CNAME .
…
```

## Appendix C – Test inventory

| Suite | Tests | Covers |
|-------|------:|--------|
| `test_validators.py` | 41 | domain normalisation, IP/CIDR, TTL, every record type, injection, account policy |
| `test_zonefile.py` | 12 | zone-file rendering, TXT splitting, serial rules |
| `test_policy.py`, `test_ml.py` | 9, 6 | decision order, ML scoring on benign/DGA/phishing names |
| `test_bind_render.py`, `test_bind_sync.py` | 8, 11 | generated files; check → swap → reload; rejected files leave live files untouched |
| `test_bind_logs.py`, `test_bind_stats.py`, `test_bind_dnssec.py`, `test_bind_layout.py` | 35, 6, 5, 4 | log parsing (real captures), correlation, cursor, ML auto-block; honest statistics; live DNSSEC state |
| `test_changes.py`, `test_dnsctl.py` | 10, 10 | shared change services in demo and bind mode; CLI |
| `test_api_*.py` | 58 | every API endpoint, validation, roles |
| `test_auth.py`, `test_sessions.py`, `test_hardening.py` | 22, 9, 24 | login, CSRF, headers, sessions, rate limits, bind-mode honesty, proxy handling |
| `test_deploy.py`, `test_client_latency.py` | 10, 11 | installer, service files, scripts; measurement tool |
| `test_demo.py`, `test_support.py`, `test_timeutil.py`, `test_manage.py` | 11, 13, 7, 3 | simulator, retention, status cards, DST-safe time maths, admin CLI |
| `e2e/test_browser.py` | 6 | headless-browser flows on every page |
| `integration/test_bind_live.py` | 7 | real `named`: zones, refused zone, RPZ, DNSSEC keys, reconfig, statistics |
