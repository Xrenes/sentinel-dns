# Sentinel DNS - LAN-client latency 20261026-0555

Server 192.168.56.10 · 300 rounds after one warm-up round, 60 ms pause between rounds · sequential UDP queries from this client

| Query | Question | Expected | Sent | OK | No answer | Other answer | p50 ms | p95 ms | p99 ms | max ms |
|-------|----------|----------|------|----|-----------|--------------|--------|--------|--------|--------|
| Authoritative A | `www.lab.local A` | NOERROR | 300 | 300 | 0 | — | 2.8 | 5.7 | 7.6 | 7.7 |
| Authoritative MX | `lab.local MX` | NOERROR | 300 | 300 | 0 | — | 2.9 | 5.7 | 7.1 | 7.3 |
| Reverse PTR | `20.56.168.192.in-addr.arpa PTR` | NOERROR | 300 | 300 | 0 | — | 2.8 | 5.5 | 7.3 | 34.7 |
| Recursive, from cache | `example.com A` | NOERROR | 300 | 300 | 0 | — | 2.6 | 5.2 | 5.9 | 9.2 |
| Recursive, DNSSEC-validated | `isc.org A` | NOERROR | 300 | 300 | 0 | — | 2.8 | 6.1 | 7.1 | 9.8 |
| Blocked by RPZ | `phishing-bank.net A` | NXDOMAIN | 300 | 300 | 0 | — | 2.7 | 5.9 | 8.3 | 10.8 |

1800 of 1800 queries answered as expected. All answers: p50 2.8 ms, p95 5.7 ms, max 34.7 ms.
