# Demo script (about 10 minutes)

Rehearse it once end to end on the VM the day before. `vm$` = terminal inside the VM,
`win>` = PowerShell on the Windows host, **Dashboard** = `https://192.168.56.10` in the browser.

## Before the audience arrives (5 minutes)

1. Start the VM. In it: `dnsctl status` shows named running, the zones loaded, DNSSEC signed and the
   blocklist size.
2. Sign in to the Dashboard as admin and leave the *Dashboard* page open.
3. Arrange the browser, a PowerShell window and the VM terminal side by side.
4. Fallback if the VM will not cooperate: on Windows run `python run.py` (demo mode with simulated
   traffic) and present every page from there.

## 1. Problem and design (1 minute)

Architecture slide: BIND 9 answers every query; Sentinel keeps zones, rules and history in SQLite and
generates BIND's files; the dashboard and `dnsctl` are two front ends over the same core.

## 2. Local zones and every record type (2 minutes)

```powershell
win> Resolve-DnsName www.lab.local -Server 192.168.56.10                        # A     192.168.56.20
win> Resolve-DnsName www.lab.local -Type AAAA -Server 192.168.56.10             # AAAA  fd00:56::20
win> Resolve-DnsName portal.lab.local -Server 192.168.56.10                     # CNAME -> www.lab.local
win> Resolve-DnsName lab.local -Type MX -Server 192.168.56.10                   # MX 10 mail.lab.local
win> Resolve-DnsName 20.56.168.192.in-addr.arpa -Type PTR -Server 192.168.56.10 # PTR   www.lab.local
```

* Dashboard → *Domains* → **Add record**: `A`, name `demo`, value `192.168.56.77`, save. Immediately:
  `win> Resolve-DnsName demo.lab.local -Server 192.168.56.10` answers 192.168.56.77. Say why it is
  instant and safe: the new zone was checked with `named-checkzone`, swapped in atomically and
  reloaded with `rndc`.
* Same from the terminal: `vm$ dnsctl record add A demo2 192.168.56.78`, then refresh *Domains*: the
  CLI change is there too (one database, one change service).
* Safety: **Add record** `CNAME`, name `www`, value `mail` is refused before anything is saved; the
  zone still serves the old answer.
* *Domains* → zone file view: the generated BIND zone with its new SOA serial.

## 3. DNSSEC (1.5 minutes)

```bash
vm$ dig @127.0.0.1 +dnssec www.lab.local A          # RRSIG next to the answer
vm$ dig @127.0.0.1 lab.local DNSKEY +multiline      # flags 257 = KSK, 256 = ZSK
vm$ dig @127.0.0.1 +dnssec isc.org A | grep flags   # "ad": BIND validated an external answer
vm$ dig @127.0.0.1 dnssec-failed.org A              # SERVFAIL: a deliberately broken signature is rejected
```

Dashboard → *Settings* → DNSSEC: algorithm ECDSAP256SHA256, KSK and ZSK, the DS record for the
parent zone, **Re-sign**.

## 4. DNS firewall (2 minutes)

* *Policies*: the categories hold the real downloaded feeds (about 340,000 names; StevenBlack, Phishing
  Army, URLhaus, EasyPrivacy, NoCoin) with their last-sync time; **Sync Feeds** downloads them again.
* `win> Resolve-DnsName amiprotected.it -Server 192.168.56.10` fails with *DNS name does not exist*: the
  Phishing Army feed lists this harmless test domain on purpose (on the open Internet it resolves).
  Dashboard → *Threats*: the query is there within seconds, category phishing, client 192.168.56.1.
* *Query Tester*: `amiprotected.it` → **Resolve** shows who answered (RPZ) and why.
* *Policies* → **Add Rule**: block `example.net`. About 5 seconds later
  `win> Resolve-DnsName example.net -Server 192.168.56.10` is NXDOMAIN. *Threats* → **Unblock** →
  it resolves again.
* *Policies*: switch a whole category (for example Social) off and on.
* Terminal: `vm$ dnsctl block add bad.example --category malware` then `vm$ dnsctl logs --blocked --limit 5`.

## 5. Protecting the server itself (1 minute)

* *Settings → ACL*: recursion is allowed only for private networks (127.0.0.0/8, 10.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16, fc00::/7, fe80::/10), so any home or office LAN
  (every Wi-Fi band and subnet) works out of the box while queries from public addresses get
  `status: REFUSED`, which closes the open-resolver / amplification hole. To show it, remove
  10.0.0.0/8 from the ACL and run `vm$ dig -b 10.0.2.15 @10.0.2.15 example.org`.
* *Settings*: ACL, forwarders, response rate limiting. *Users*: admin and viewer roles, audit trail,
  login activity. The dashboard is HTTPS-only with rate-limited logins.

## 6. Performance (1 minute)

* `vm$ dig @127.0.0.1 example.org | grep "Query time"` twice: the second answer comes from the cache
  (0–1 ms).
* Results table from `docs/results/` (record checks, DNSSEC, firewall, cache, `dnsperf` queries per
  second). Dashboard cache-hit card = BIND's own statistics channel.

## 7. Analytics and wrap-up (1 minute)

*Analytics*: 24 h / 7 d traffic, record types, top domains and clients, blocks by category. Close
with the engineering principles: standards (RFC 1034/1035, RFC 4033–4035, RPZ), privacy (retention,
client anonymisation, admin-only logs), sustainability (caching, a small VM), and the trade-offs
(security vs. performance, blocking vs. false positives).

## If something goes wrong on stage

| Symptom | Fix |
|---------|-----|
| Dashboard shows 502 | `vm$ sudo systemctl restart sentinel` |
| A new block rule is not active yet | wait 5 s (RPZ update interval); `vm$ dnsctl block list` |
| *The change is saved, but 'rndc …' failed* | `vm$ sudo systemctl start named` |
| Windows shows an old answer | `win> Clear-DnsClientCache`, query again |
| VM network gone after a reboot | `vm$ ip -4 addr` should show 192.168.56.10; rerun `install.sh` |
