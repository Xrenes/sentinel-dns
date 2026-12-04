# BIND 9 Integration — contract (milestones 1–5)

This document fixes the interfaces between the parts that make Sentinel drive a real BIND 9
server. Code, the `dnsctl` CLI, the provisioning scripts and the tests are written against it.

Status: implemented. Unit tests use a recording fake for the BIND tools; `tests/integration/test_bind_live.py`
(`pytest -m bind`, Linux, root) runs the same code against a throwaway `named` (verified with BIND 9.20).

## 1. Roles

* **Sentinel's SQLite database is the source of truth** for zones, records, block/allow rules,
  categories and settings. BIND's files are *generated* from it.
* Every change (dashboard **or** `dnsctl`) goes through `dnscore.services.changes`, which updates the
  database and, in `bind` mode, publishes the affected BIND file.
* Publishing = render text → write `<file>.new` → validate with `named-checkzone` / `named-checkconf`
  → atomically replace the file (previous copy kept as `<file>.bak`) → `rndc reload <zone>` /
  `rndc reconfig`. If validation fails nothing changes on disk. If `rndc` fails (e.g. named is
  stopped), the new file stays in place (it matches the database and loads when named starts) and the
  error is reported to the caller.
* `demo` mode never touches BIND (unchanged behaviour).
* One change at a time: every `BindSync` publish holds a process-wide lock and an `flock` on the
  configuration folder, so dashboard requests (8 worker threads) and `dnsctl` processes never interleave
  their writes and rndc commands. Publishing `zones.conf` first writes any device zone file that is missing
  (a device change that failed half-way), so named is never told to load a file that does not exist.
* Which zone a change rewrites: custom rules and the `other` switch rewrite only the
  small rules zone (under a second on the lab server); feed category switches and feed syncs rewrite the
  feeds zone (~500,000 names: about 5-10 s, then named loads it in the background for up to a minute).

## 2. Paths and settings (`Config.bind`, a frozen `BindLayout`)

| Field | Default | Env var |
|-------|---------|---------|
| `conf_dir` | `/etc/bind/sentinel` | `SENTINEL_BIND_CONF_DIR` |
| `zone_dir` | `/var/lib/bind/sentinel` | `SENTINEL_BIND_ZONE_DIR` |
| `key_dir` | `/var/lib/bind/keys` | `SENTINEL_BIND_KEY_DIR` |
| `cache_dir` | `/var/cache/bind` (named's `directory`) | `SENTINEL_BIND_CACHE_DIR` |
| `log_file` | `/var/log/named/queries.log` | `SENTINEL_BIND_LOG` |
| `server` / `port` | `127.0.0.1` / `53` | `SENTINEL_BIND_SERVER` / `SENTINEL_BIND_PORT` |
| `stats_url` | `http://127.0.0.1:8053/json/v1` | `SENTINEL_BIND_STATS_URL` |
| `rpz_zone` | `rpz.local` (administrator rules) | `SENTINEL_RPZ_ZONE` |
| `rpz_feeds_zone` | `rpz-feeds.local` (downloaded threat feeds) | `SENTINEL_RPZ_FEEDS_ZONE` |
| `rndc` / `rndc_conf` | `rndc` / none (adds `-c <file>`) | `SENTINEL_RNDC` / `SENTINEL_RNDC_CONF` |
| `checkzone` / `checkconf` | `named-checkzone` / `named-checkconf` | `SENTINEL_NAMED_CHECKZONE` / `SENTINEL_NAMED_CHECKCONF` |

`BindLayout.zone_path(zone)` → `zone_dir / f"db.{zone}"`.

## 3. Files Sentinel generates

| File | Contents | Applied with |
|------|----------|--------------|
| `conf_dir/options.conf` | `acl "trusted"` (127.0.0.1, ::1 + settings `acl`), `options { … }` (`directory` = `cache_dir`, forwarders + `forward first`, recursion and cache only for `trusted`, `allow-transfer { none; }`, `dnssec-validation auto`, `querylog yes`, RRL with settings `rrl_rps`, `response-policy { zone "rpz.local"; zone "rpz-feeds.local"; } qname-wait-recurse no min-update-interval 5` so firewall changes apply within seconds instead of BIND's default 60 s), `statistics-channels` on 127.0.0.1:8053, `logging` (categories `queries` **and** `rpz` → one channel writing `log_file` with `print-time/print-category/print-severity yes`) | `named-checkconf`, `rndc reconfig` |
| `conf_dir/zones.conf` | `dnssec-policy "sentinel"` (separate KSK + ZSK, ECDSAP256SHA256), forward zone (`dnssec-policy "sentinel"; inline-signing yes; key-directory key_dir`), reverse zone, the two RPZ zones (`allow-query { localhost; }`) | `named-checkconf`, `rndc reconfig` |
| `zone_dir/db.<forward zone>` | rendered by `dnscore.zonefile.render_zone` (serial bumped by every record change) | `named-checkzone`, `rndc reload <zone>` |
| `zone_dir/db.<reverse zone>` | same | same |
| `zone_dir/db.rpz.local` (rules zone, consulted first) | SOA/NS + for every blocked name `name CNAME .` and `*.name CNAME .`; for every allow rule `name CNAME rpz-passthru.` and `*.name CNAME rpz-passthru.`. Source: custom block rules. Names covered by an allow rule (the name or a parent) and names inside local zones are left out — this reproduces `dnscore.policy.evaluate` | `named-checkzone`, `rndc reload rpz.local` |
| `zone_dir/db.rpz-feeds.local` (feeds zone) | Same layout; every name of the *enabled* feed categories downloaded by `dnscore/feeds.py` (StevenBlack, EasyPrivacy, URLhaus, Phishing Army, NoCoin; ~340,000 names). Local names and names whose parent is listed are left out; allow rules need no exclusion because the rules zone is consulted first | `named-checkzone` (300 s limit), `rndc reload rpz-feeds.local` |

| `zone_dir/db.dev-<hash>.rpz.local` (one per device) | Block rules for one device or subnet (`device_rules` table). `zones.conf` always uses **views**: view `lab` (`match-clients { any; }`, with devices `{ !<device>; …; any; }`) holds every zone as above; each device gets view `dev-<hash>` (`match-clients { <device>; }`) with `response-policy { zone "dev-<hash>.rpz.local"; zone "rpz.local"; zone "rpz-feeds.local"; }`, the lab zones shared with `in-view "lab"`, and its own copies of the two policy zones (BIND does not allow `in-view` for response-policy zones). A device rule therefore wins over an allow rule for that device only. At most 8 devices (each view loads the feeds zone again) | `named-checkzone`; a new or removed device → `rndc reconfig` (named keeps the `lab` view's loaded zones, so other clients stay protected); otherwise `rndc reload <zone> IN <view>` |

Every `rndc reload`/`sign` of a zone names its view (`rndc reload rpz.local IN lab`, once per view that loads
it). The installer disables Ubuntu's `named.conf.default-zones` (kept as `.orig`) because BIND refuses zones
outside views once views exist. Why the `lab` view exists even without devices: switching between no views and
views moved every zone into a new view, named reloaded them all, and the feeds zone (about 500,000 names) did not
block anything for 3-4 s, for every client (measured on the lab server with a client asking every 0.25 s).

`/etc/bind/named.conf.options` contains only `include "/etc/bind/sentinel/options.conf";` and
`/etc/bind/named.conf.local` only `include "/etc/bind/sentinel/zones.conf";` (written once by
`scripts/install.sh`; the originals are kept as `*.orig`).

## 4. Python modules

```python
# dnscore/bind/ops.py
class BindError(Exception):            # .stage: "check" | "reload" | "query"; .output: str
Runner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]
def run_command(args, timeout) -> CompletedProcess   # fixed argument list, never a shell string
def install_file(path, text, *, check: Callable[[Path], object]) -> bool   # False: file already current

# dnscore/bind/render.py  (pure functions, no I/O)
def render_options(settings: Mapping, layout: BindLayout) -> str
def render_zones(cfg: Config) -> str
def render_rpz(entries: RpzEntries, *, serial: int, forward_zone: str) -> str

# dnscore/bind/sync.py
@dataclass(frozen=True)
class BindSync:
    layout: BindLayout
    runner: Runner = run_command
    def check_zone_text(self, zone: str, text: str) -> None            # BindError(stage="check")
    def publish_zone(self, conn, cfg, zone: str, *, reload=True, force=False) -> bool   # True: file changed
    def publish_rpz(self, conn, cfg, *, now: int, reload=True, force=False, feeds=True) -> int  # both zones
                                                                       # feeds=False: rules zone only
    def publish_config(self, conn, cfg, *, reload=True, force=False) -> bool  # options.conf + zones.conf
    def publish_all(self, conn, cfg, *, now: int, reload=True) -> dict        # dnsctl sync; one rndc reload
    def sign(self, zone: str) -> None                                  # rndc sign <zone>
    def check_all(self, cfg) -> list[str]                              # named-checkconf + checkzone per zone

# dnscore/bind/dnssec.py
def read_state(layout, zone, *, exchange=udp_exchange) -> dict   # DNSKEY/RRSIG via dnspython from layout.server:port
                                            # keys of the dashboard's DNSSEC view; enabled None if unreachable
def cached_state(layout, zone, *, now=None, exchange=udp_exchange) -> dict   # same, cached for 30 s

# dnscore/bind/statschannel.py
def cache_hit_rate(stats_url, timeout=1.0) -> float | None   # resolver cache hits / (hits + misses), in %
def read_counters(stats_url, timeout=1.0) -> Counters | None # QueryHits/QueryMisses + QryRTT histogram, all client views
def server_info(stats_url, timeout=1.0) -> ServerInfo | None # named version and boot-time (DNS ENGINE card)
class StatsSampler:                         # called by BindLogIngestor after each poll; stores the growth of
    def __call__(self, conn) -> bool        # the counters every 60 s in table bind_stats (restart-safe)

# dnscore/bind/logs.py
def parse_line(line) -> QueryLine | RpzRewrite | None
def ingest_lines(conn, lines, *, snapshot, anonymize) -> IngestResult
class BindLogIngestor:                      # background thread of the web app in bind mode
    def poll(self, conn) -> IngestResult    # reads at most 1 MiB per poll, every 2 s; then runs on_poll (sampler)

# dnscore/services/changes.py  — the ONLY place that mutates zones/rules/categories/settings
@dataclass(frozen=True)
class ChangeContext:
    conn: sqlite3.Connection
    cfg: Config
    actor: str                 # dashboard username, or "cli:<os user>"
    now: int
    bind: BindSync | None      # None in demo mode
def create_record(ctx, zone, payload) -> dict      # {"record": {...}, "zone": {...}}
def update_record(ctx, record_id, payload) -> dict
def delete_record(ctx, record_id) -> dict
def create_rule(ctx, payload) -> dict              # payload: domain, action, category, note, replace
def delete_rule(ctx, rule_id) -> dict
def set_category(ctx, key, enabled) -> dict
def update_ml(ctx, payload) -> dict                # threshold, auto_block
def sync_feeds(ctx, rng) -> dict                   # demo: simulated sync; bind: re-publish RPZ
def update_settings(ctx, payload) -> dict          # forwarders, acl, retention_days, rrl_rps, anonymize_clients
def sign_zone(ctx) -> dict                         # demo: new simulated keys; bind: rndc sign
```

Record changes are validated *before* they are committed: the candidate zone text is rendered with the
change applied and checked with `named-checkzone`, so e.g. "CNAME and other data" is refused with HTTP
422 and the database is untouched. API mapping: `BindError(stage="check")` → 422,
`stage="reload"` → 502 (change saved, BIND did not reload; the message says so).

## 5. Logs → database (bind mode)

* One log file (`log_file`) receives the `queries` and `rpz` categories, e.g.
  `25-Oct-2026 15:03:07.120 queries: info: client @0x7f2c 192.168.56.101#41234 (bad.example): query: bad.example IN A +E(0)K (192.168.56.10)`
  `25-Oct-2026 15:03:07.121 rpz: info: client @0x7f2c 192.168.56.101#41234 (bad.example): rpz QNAME NXDOMAIN rewrite bad.example/A/IN via bad.example.rpz.local`
* `dnscore/bind/logs.py` parses both; a query line becomes a `query_log` row (`action='allowed'`,
  `rcode='NOERROR'`, `cached=0`, `response_ms=0`, **`measured=0`**); a matching rpz rewrite (same client
  address, name and type within a few seconds) turns that row into `action='blocked'` with category /
  source / severity from `dnscore.policy.evaluate` (rcode `NXDOMAIN` or `NOERROR` for NODATA).
  PASSTHRU rewrites leave the row allowed.
* Position is kept in the settings key `bind_log_cursor` (`{"inode": …, "offset": …}`); rotation or
  truncation restarts at offset 0.
* Sentinel's health checks are not traffic: the status probe (`lab.local SOA`, every 10 s while a page is
  open) and the DNSSEC panel (`DNSKEY`/`SOA`, every 30 s) ask named from the dedicated loopback address
  `127.0.53.53` (`dnscore/bind/client.py`, only when named is on 127.0.0.1), and the ingestor skips every
  line from that address (`IngestResult.own`). Query Tester lookups are real lookups: they keep the normal
  address and appear once, as the server's own queries (Sentinel stores no row of its own in bind mode).
  When named answers NXDOMAIN and Sentinel's rules or feeds block the name, the Query Tester shows BLOCKED.
* Feeds: `dnscore/feeds.py` downloads each category's public list (HTTPS, size-capped, every name validated)
  and replaces the category's rows; a failed or empty download keeps the previous list. It runs from
  `dnsctl blocklist update`, *Sync Feeds* and `sentinel-feeds.timer` (every 6 hours). Bind mode never
  enforces the demo pool's sample names: older installs have them removed at start-up.
* `query_log.measured` (INTEGER NOT NULL DEFAULT 1, migrated with `ALTER TABLE`): BIND logs have no
  latency or cache information, so averages of `response_ms` and the cache-hit rate use measured rows
  only and are `null` ("—" in the UI) when there are none.
* `bind_stats` (bind mode): every 60 s `StatsSampler` reads named's statistics channel and stores how much
  the resolver counters grew: cache `QueryHits` / `QueryMisses` and the upstream round-trip histogram
  (`QryRTT10` … `QryRTT1600+`, each bucket counted at its midpoint: 5, 55, 300, 650, 1200, 2400 ms).
  Cache hit rate = hits / (hits + misses); **estimated** response time = upstream round-trip time /
  (hits + misses), because a cache hit is answered in about a millisecond. Checked against latency measured
  at the client for 80 uncached real names: 301 ms estimated vs 363 ms measured (the histogram leaves out
  retries and timeouts, so the estimate errs low); 10 repeated names: 10 cache hits, 0.9 ms measured. These
  values win over measured rows wherever samples exist (dashboard, analytics, `dnsctl stats`; labelled
  "est."). A counter that goes down (named restarted or rebuilt its views) starts a new count instead of
  producing a negative one; the first reading after Sentinel starts is only the baseline. Until the first
  sample exists the dashboard reads named's cache-hit ratio since start-up directly. Samples follow the
  query-log retention.

## 6. Command line (`python -m cli.dnsctl`, installed as `/usr/local/bin/dnsctl`)

```
dnsctl status                                   dnsctl dnssec status | sign
dnsctl record list [--zone Z] [--type T]        dnsctl test NAME [--type A]
dnsctl record add TYPE NAME VALUE [--ttl N] [--priority N] [--zone Z]
dnsctl record edit ID [--type T] [--name N] [--value V] [--ttl N] [--priority N]
dnsctl record del ID                            dnsctl stats [--range 24h|7d]
dnsctl block add DOMAIN [--category C] [--note TEXT] [--replace]
dnsctl block allow DOMAIN [--note TEXT] [--replace]
dnsctl block del DOMAIN                         dnsctl block list
dnsctl blocklist list | enable KEY | disable KEY | update
dnsctl logs [--follow] [--blocked] [--limit N]  dnsctl check
dnsctl sync [--no-reload]                       # write every BIND file from the database
```

Exit codes: 0 ok, 1 invalid input / not found, 2 BIND error. Mutations are audited as `cli:<user>`.
The CLI opens the same database as the dashboard (`load_config()`), initialises the schema and runs
`bootstrap` (never creates users — the dashboard creates the first admin).

## 7. Deployment (VirtualBox, Ubuntu Server/Desktop 24.04)

* `scripts/vm/setup-vm.ps1` (Windows host): adds a host-only NIC (`VirtualBox Host-Only Ethernet
  Adapter`, 192.168.56.0/24) and a shared folder `sentinel` → the project, 2 vCPUs.
* `scripts/install.sh` (inside the VM, as root): BIND + tools, static `192.168.56.10/24` on the
  host-only NIC, user `sentinel` (member of group `bind`), `/opt/sentinel` + venv, directories
  (`conf_dir` sentinel:bind 2750, `zone_dir` bind:bind 2775, `key_dir` bind:bind 2770,
  `/var/log/named` bind:bind 2750), the two include files, AppArmor local override for the
  Sentinel paths, `dnsctl sync --no-reload` → `named-checkconf -z` → restart named (either failure
  restores the original includes), systemd unit
  `sentinel.service` (`SENTINEL_MODE=bind`, `SENTINEL_SECURE_COOKIES=true`,
  `SENTINEL_TRUSTED_PROXY=127.0.0.1`, waitress on 127.0.0.1:8080), nginx HTTPS reverse proxy with a
  self-signed certificate on 192.168.56.10:443, and `/usr/local/bin/dnsctl`.
* `scripts/measure.sh` (inside the VM): the test plan of DESIGN.md §7 → `docs/results/`.
* Step-by-step instructions and troubleshooting: `docs/DEPLOY.md`.
