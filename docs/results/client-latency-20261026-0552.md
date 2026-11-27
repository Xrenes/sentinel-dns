# Sentinel DNS - LAN-client latency 20261026-0552

Server 192.168.56.10 · 300 rounds after one warm-up round · sequential UDP queries from this client

| Query | Question | Expected | Sent | OK | No answer | Other answer | p50 ms | p95 ms | p99 ms | max ms |
|-------|----------|----------|------|----|-----------|--------------|--------|--------|--------|--------|
| Authoritative A | `www.lab.local A` | NOERROR | 300 | 298 | 2 | — | 3.0 | 6.9 | 9.4 | 12.3 |
| Authoritative MX | `lab.local MX` | NOERROR | 300 | 297 | 3 | — | 3.1 | 7.1 | 11.6 | 20.0 |
| Reverse PTR | `20.56.168.192.in-addr.arpa PTR` | NOERROR | 300 | 298 | 2 | — | 3.1 | 7.0 | 10.2 | 10.9 |
| Recursive, from cache | `example.com A` | NOERROR | 300 | 299 | 1 | — | 3.0 | 6.2 | 10.7 | 17.8 |
| Recursive, DNSSEC-validated | `isc.org A` | NOERROR | 300 | 298 | 2 | — | 3.2 | 6.0 | 10.7 | 13.4 |
| Blocked by RPZ | `phishing-bank.net A` | NXDOMAIN | 300 | 300 | 0 | — | 3.1 | 6.1 | 7.3 | 11.3 |

1790 of 1800 queries answered as expected. All answers: p50 3.1 ms, p95 6.4 ms, max 20.0 ms.
