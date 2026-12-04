# Sentinel DNS — Next Steps

_Last updated: 2026-11-28 · Showcase target: before 23 Dec 2026_

## Where things stand

- Real BIND 9.18 server running in WSL (Ubuntu-24.04), dashboard at https://localhost. No demo data.
- Verified on real data: blocking/unblocking, per-device rules, threat feeds (~340k names),
  ad and tracker blocking, DNSSEC, Query Tester, users/roles, settings.
- Live UI test: 69/69 passed. Test suite: 484 passed (Windows), 10 live BIND tests passed.
- This PC sends its DNS to Sentinel only while Sentinel answers: guard from
  `scripts\windows\sentinel-dns.ps1` (installed 2026-11-29; `status` / `uninstall`). The earlier fixed
  NRPT rule broke the internet on every network whenever WSL was stopped.
- YouTube is blocked (7 custom rules, note "YouTube (app + videos)"). Delete them on Policies to unblock.
- All code changes are **uncommitted** on `main`.

## Feature plan (minimal, in build order)

### 1. Click a dashboard card → full report
New **Reports** page, opened pre-filtered from each card:

| Card | Report |
|---|---|
| DNS Queries Today | Every lookup today: time, device (name + IP), domain, type, result |
| Threats Blocked | Blocked lookups, with category and reason |
| Queries Allowed | Allowed lookups |
| Avg Response Time (est.) | Hour-by-hour estimate from BIND statistics, with lookups and cache hits |

- Search (domain, device name/IP) as you type; filters for date range, result, device, category.
- Pages of 100, newest first. CSV export optional.
- Per-lookup response time does not exist in BIND's logs, so that report is hourly and labelled an estimate.

### 2. Devices page
- List of devices seen: name, IP, last seen, lookups today, blocked today.
- Admins can rename a device ("Ali's phone"); viewers see names only. Names show everywhere.
- Click a device → its traffic report: top sites, blocked attempts, activity over time, searchable query list.
- Names are tied to IP. Use DHCP reservations on the router so IPs don't change.

### 3. Blocklist category lists (Policies page)
- "View list" button on each category card → searchable, paged list of its domains.
- **Half-built, not deployed:** started in `dnscore/repositories/policies.py`, `web/api/policies.py`,
  `web/static/js/pages/policies.js`, `web/static/css/pages.css`. Finish (plus tests) or revert.
  Note: these 4 files now have CRLF line endings; convert back to LF before committing.

### 4. Search on the Domains (records) page
- Filter DNS records by name, type or value.

## Ideas for later (not planned yet)
- "Bypass prevention" category: block public DoH/DoT servers, Firefox `use-application-dns.net` signal, VPN sites.
- One-click service blocking (YouTube, TikTok, Instagram, Netflix…).
- Scheduled blocking (e.g. social media 9–5).
- Per-device ad blocking on/off.
- Safe Search enforcement; alerts (email/Telegram); PDF/CSV weekly report.
- ML: **removed** (not in the proposal), 2026-12-05.

## Deployment steps for network-wide control
1. **Keep WSL running** — WSL stops when idle, which takes down the dashboard and Sentinel filtering for this PC
   (the internet keeps working: the guard switches back to normal DNS). Fix: `vmIdleTimeout=-1` in
   `C:\Users\HomePC\.wslconfig` (needs your OK), or keep a WSL window open.
2. **Run Sentinel on a real network address** — a bridged Linux VM, Raspberry Pi or mini-PC, on a router you control.
3. **Router DHCP DNS → Sentinel's IP** — every device is covered and appears separately.
4. **Router firewall** — block outgoing port 53 and 853 except from Sentinel, so devices can't bypass it.
5. **Phones anywhere (Wi-Fi + mobile data)** — Tailscale with Sentinel as its DNS server
   (Android Private DNS set to Off/Automatic).
6. **Optional test before a router:** this PC's Mobile Hotspot (phone joins, PC forwards its DNS to Sentinel).
   Not yet verified. All hotspot devices would show as one device.

## Open decisions
- [ ] Approve the `.wslconfig` change to keep WSL running?
- [ ] Which router/network to use for the showcase?
- [ ] Finish or revert the half-built category list (step 3)?
- [ ] Start building step 1 (Reports)?
- [ ] Commit the current changes (on a new branch)?
- [ ] Keep the YouTube block and "Social" category settings as they are?

## Known limits (say these in the showcase)
- DNS filtering sees domain names, not page content or data volume.
- Encrypted DNS (browser "Secure DNS", Android Private DNS with a provider), VPNs and manual DNS bypass it
  unless the router blocks them.
- YouTube/Facebook/Instagram ads can't be blocked by DNS without blocking the service.
- AppArmor is off in WSL (a WSL limit); fine for the demo, use a real Linux host in production.
