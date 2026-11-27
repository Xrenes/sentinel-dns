# Sentinel DNS - LAN-client latency 20261026-0549

Server 192.168.56.10 · 100 rounds after one warm-up round · sequential UDP queries from this client

| Query | Question | Expected | Sent | OK | Failed | p50 ms | p95 ms | p99 ms | max ms |
|-------|----------|----------|------|----|--------|--------|--------|--------|--------|
| Authoritative A | `www.lab.local A` | NOERROR | 100 | 100 | 0 | 3.0 | 6.3 | 8.8 | 10.3 |
| Authoritative MX | `lab.local MX` | NOERROR | 100 | 100 | 0 | 3.2 | 6.0 | 7.4 | 8.5 |
| Reverse PTR | `20.56.168.192.in-addr.arpa PTR` | NOERROR | 100 | 100 | 0 | 3.4 | 6.1 | 7.3 | 7.6 |
| Recursive, from cache | `example.com A` | NOERROR | 100 | 99 | 1 | 3.5 | 5.9 | 8.6 | 8.6 |
| Recursive, DNSSEC-validated | `isc.org A` | NOERROR | 100 | 98 | 2 | 3.4 | 7.2 | 369.5 | 369.5 |
| Blocked by RPZ | `phishing-bank.net A` | NXDOMAIN | 100 | 100 | 0 | 3.2 | 5.4 | 6.4 | 10.7 |

597 of 600 queries answered as expected. All answers: p50 3.3 ms, p95 6.1 ms, max 369.5 ms.
