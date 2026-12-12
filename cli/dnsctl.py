"""dnsctl - manage Sentinel DNS from a terminal, through the same core as the dashboard.

    python -m cli.dnsctl status
    python -m cli.dnsctl record add A www 192.168.56.20
    python -m cli.dnsctl block add bad.example.com --category malware
    python -m cli.dnsctl test www.lab.local

On the server it is installed as /usr/local/bin/dnsctl (runs as the sentinel user, SENTINEL_MODE=bind).
Exit codes: 0 ok, 1 invalid input or not found, 2 BIND rejected or did not apply a change.
"""
from __future__ import annotations

import functools
import getpass
import os
import random
import sqlite3
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

import click

from dnscore import db
from dnscore.bind import dnssec
from dnscore.bind.ops import BindError
from dnscore.bind.sync import BindSync
from dnscore.config import Config, load_config
from dnscore.errors import NotFoundError, ValidationError
from dnscore.repositories import policies, querylog, records, settings, stats
from dnscore.services import bootstrap, changes, resolver
from dnscore.services.status import system_status
from dnscore.timeutil import get_zone, now_ts, range_start, to_local
from dnscore.validators import normalize_domain, validate_cidr

FOLLOW_SECONDS = 1.0
STATUS_WORDS = {"resolved": "RESOLVED", "blocked": "BLOCKED", "nxdomain": "NXDOMAIN", "nodata": "NO DATA",
                "timeout": "TIMEOUT", "error": "ERROR"}


def _actor() -> str:
    """Audit name: the administrator behind the /usr/local/bin/dnsctl wrapper, else the OS user."""
    explicit = os.environ.get("SENTINEL_CLI_USER", "").strip()
    if explicit:
        return f"cli:{explicit}"
    try:
        return f"cli:{getpass.getuser()}"
    except (OSError, KeyError):
        return "cli:unknown"


@dataclass(frozen=True)
class Session:
    cfg: Config
    conn: sqlite3.Connection
    bind: Any = None  # dnscore.bind.sync.BindSync in bind mode (a fake in tests); None in demo mode

    def context(self) -> changes.ChangeContext:
        publisher = self.bind if self.cfg.mode == "bind" else None
        return changes.ChangeContext(conn=self.conn, cfg=self.cfg, actor=_actor(), now=now_ts(), bind=publisher)


class BindFailure(click.ClickException):
    exit_code = 2


def _guard(command: Callable) -> Callable:
    """Turn expected failures into a one-line error and the documented exit code."""
    @functools.wraps(command)
    def wrapper(*args, **kwargs):
        try:
            return command(*args, **kwargs)
        except (ValidationError, NotFoundError) as error:
            raise click.ClickException(str(error)) from None
        except BindError as error:
            raise BindFailure(str(error)) from None

    return wrapper


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    data = [list(headers)] + [["" if cell is None else str(cell) for cell in row] for row in rows]
    widths = [max(len(row[i]) for row in data) for i in range(len(headers))]
    return "\n".join("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in data)


def _when(session: Session, ts: int | None) -> str:
    return to_local(ts, get_zone(session.cfg.timezone)).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def _open_session() -> Session:
    try:
        cfg = load_config()
    except ValueError as error:
        raise click.ClickException(str(error)) from None
    conn = db.connect(cfg.db_path)
    db.init_schema(conn)
    bootstrap.bootstrap(conn, cfg, now=now_ts())  # never creates users: the dashboard creates the first admin
    return Session(cfg=cfg, conn=conn, bind=BindSync(cfg.bind) if cfg.mode == "bind" else None)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.pass_context
def cli(ctx: click.Context) -> None:
    """Sentinel DNS from the terminal: zones, firewall, DNSSEC, statistics and logs.

    Uses the same database and rules as the dashboard (configured with the SENTINEL_* environment).
    """
    if ctx.obj is None:
        ctx.obj = _open_session()
        ctx.call_on_close(ctx.obj.conn.close)


@cli.command()
@click.pass_obj
@_guard
def status(session: Session) -> None:
    """BIND, threat feeds and DNSSEC at a glance."""
    now, cfg = now_ts(), session.cfg
    report = system_status(session.conn, mode=cfg.mode, started_at=now, now=now, zone=cfg.zone, bind=cfg.bind)
    click.echo(f"Sentinel DNS {report['version']} · mode {cfg.mode} · {report['overall'].upper()}")
    click.echo(_protection_line(session))
    click.echo(_table(("COMPONENT", "STATE", "DETAIL"),
                      [(card["title"], card["state"], card["detail"]) for card in report["cards"]]))


def _protection_line(session: Session) -> str:
    state = settings.protection(session.conn)
    if state["enabled"]:
        return "Protection: ON (rules, threat feeds and device rules are blocking)"
    since = f" since {_when(session, state['since'])}" if state["since"] else ""
    return f"Protection: OFF{since} - nothing is blocked (turn on: dnsctl protection on)"


@cli.command("acl")
@click.argument("networks", nargs=-1)
@click.pass_obj
@_guard
def acl_command(session: Session, networks: tuple[str, ...]) -> None:
    """Show which networks may resolve Internet names, or set them (dnsctl acl 192.168.56.0/24 192.168.137.0/24)."""
    if networks:
        current = settings.get_many(session.conn, changes.SETTINGS_KEYS)
        changes.update_settings(session.context(), {**current, "acl": list(networks)})
    click.echo("Recursion allowed for: " + ", ".join(settings.get(session.conn, "acl")))
    click.echo("(lab names are answered for everyone; other clients get REFUSED for Internet names)")


@cli.command("protection")
@click.argument("state", required=False, type=click.Choice(["on", "off"]))
@click.pass_obj
@_guard
def protection_command(session: Session, state: str | None) -> None:
    """Show the master switch, or turn all blocking off / back on for every device."""
    if state is not None:
        changes.set_protection(session.context(), {"enabled": state == "on"})
    click.echo(_protection_line(session))


# --- zone records ---------------------------------------------------------------------------------

@cli.group()
def record() -> None:
    """List, add, edit and delete zone records."""


@record.command("list")
@click.option("--zone", help="Zone to list (default: the forward zone).")
@click.option("--type", "rtype", help="Only this record type, e.g. A or MX.")
@click.pass_obj
@_guard
def record_list(session: Session, zone: str | None, rtype: str | None) -> None:
    rows = records.list_records(session.conn, zone or session.cfg.zone)
    chosen = [row for row in rows if not rtype or row["type"] == rtype.upper()]
    click.echo(_table(("ID", "NAME", "TYPE", "VALUE", "TTL"),
                      [(r["id"], r["name"], r["type"], f"{r['priority']} {r['value']}" if r["type"] in ("MX", "SRV")
                        else r["value"], r["ttl"]) for r in chosen]))


@record.command("add")
@click.argument("rtype", metavar="TYPE")
@click.argument("name")
@click.argument("value")
@click.option("--ttl", type=int, help="Time to live in seconds (default 3600).")
@click.option("--priority", type=int, help="MX/SRV priority (default 10).")
@click.option("--zone", help="Zone (default: the forward zone; PTR records need the reverse zone).")
@click.pass_obj
@_guard
def record_add(session: Session, rtype: str, name: str, value: str, ttl: int | None, priority: int | None,
               zone: str | None) -> None:
    payload = {"type": rtype, "name": name, "value": value, "ttl": ttl, "priority": priority}
    result = changes.create_record(session.context(), zone or session.cfg.zone, payload)
    _report_record("Added", result)


@record.command("edit")
@click.argument("record_id", type=int, metavar="ID")
@click.option("--type", "rtype")
@click.option("--name")
@click.option("--value")
@click.option("--ttl", type=int)
@click.option("--priority", type=int)
@click.pass_obj
@_guard
def record_edit(session: Session, record_id: int, **changed: Any) -> None:
    current = records.require_record(session.conn, record_id)
    merged = {"type": current["type"], "name": current["name"], "value": current["value"], "ttl": current["ttl"],
              "priority": current["priority"]}
    updates = {("type" if key == "rtype" else key): value for key, value in changed.items() if value is not None}
    _report_record("Updated", changes.update_record(session.context(), record_id, {**merged, **updates}))


@record.command("del")
@click.argument("record_id", type=int, metavar="ID")
@click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
@click.pass_obj
@_guard
def record_del(session: Session, record_id: int, yes: bool) -> None:
    current = records.require_record(session.conn, record_id)
    if not yes:
        click.confirm(f"Delete {changes.describe_record(current)}?", abort=True)
    result = changes.delete_record(session.context(), record_id)
    click.echo(f"Deleted {changes.describe_record(current)} · serial {result['zone']['serial']}")


def _report_record(verb: str, result: dict) -> None:
    rec, zone = result["record"], result["zone"]
    click.echo(f"{verb} {rec['type']} {rec['name']} -> {rec['value']} in {zone['name']} · serial {zone['serial']}")


# --- firewall -------------------------------------------------------------------------------------

@cli.group()
def block() -> None:
    """Custom block and allow rules (they override the category lists)."""


def _add_rule(session: Session, domain: str, action: str, category: str, note: str, replace: bool) -> None:
    payload = {"domain": domain, "action": action, "category": category, "note": note, "replace": replace}
    rule = changes.create_rule(session.context(), payload)
    click.echo(f"{rule['action'].capitalize()} rule for {rule['domain']} ({rule['category']}) saved")


@block.command("add")
@click.argument("domain")
@click.option("--category", default="other", show_default=True)
@click.option("--note", default="")
@click.option("--replace", is_flag=True, help="Replace an existing rule for the same name.")
@click.option("--device", default="", help="Block only for this device's IP address (or subnet).")
@click.pass_obj
@_guard
def block_add(session: Session, domain: str, category: str, note: str, replace: bool, device: str) -> None:
    if device:
        payload = {"client": device, "domain": domain, "category": category, "note": note}
        rule = changes.create_device_rule(session.context(), payload)
        click.echo(f"Block rule for {rule['domain']} ({rule['category']}) saved for device {rule['client']}")
        return
    _add_rule(session, domain, "block", category, note, replace)


@block.command("allow")
@click.argument("domain")
@click.option("--note", default="")
@click.option("--replace", is_flag=True, help="Turn an existing block rule into this allow rule.")
@click.pass_obj
@_guard
def block_allow(session: Session, domain: str, note: str, replace: bool) -> None:
    _add_rule(session, domain, "allow", "other", note, replace)


@block.command("del")
@click.argument("domain")
@click.option("--device", default="", help="Remove the rule for this device only.")
@click.pass_obj
@_guard
def block_del(session: Session, domain: str, device: str) -> None:
    name = normalize_domain(domain)
    if device:
        client = validate_cidr(device, "device")
        found = next((r for r in policies.list_device_rules(session.conn)
                      if r["domain"] == name and r["client"] == client), None)
        if found is None:
            raise NotFoundError(f"There is no rule for {name} on device {client}")
        changes.delete_device_rule(session.context(), found["id"])
        click.echo(f"Removed the block rule for {name} on device {client}")
        return
    rule = next((r for r in policies.list_rules(session.conn) if r["domain"] == name), None)
    if rule is None:
        raise NotFoundError(f"There is no rule for {name}")
    changes.delete_rule(session.context(), rule["id"])
    click.echo(f"Removed the {rule['action']} rule for {name}")


@block.command("list")
@click.pass_obj
@_guard
def block_list(session: Session) -> None:
    rules = [{**r, "client": "all"} for r in policies.list_rules(session.conn)]
    rules += [{**r, "action": "block"} for r in policies.list_device_rules(session.conn)]
    click.echo(_table(("DOMAIN", "ACTION", "DEVICE", "CATEGORY", "BY", "CREATED", "NOTE"),
                      [(r["domain"], r["action"], r["client"], r["category"], r["created_by"],
                        _when(session, r["created_at"]), r["note"]) for r in rules]))


@cli.group()
def blocklist() -> None:
    """Blocklist categories (threat feeds)."""


@blocklist.command("list")
@click.pass_obj
@_guard
def blocklist_list(session: Session) -> None:
    rows = policies.list_categories(session.conn)
    click.echo(_table(("CATEGORY", "STATE", "DOMAINS", "SEVERITY", "LAST SYNC"),
                      [(c["key"], "on" if c["enabled"] else "off", c["domain_count"], c["severity"],
                        _when(session, c["last_synced_at"])) for c in rows]))


@blocklist.command("enable")
@click.argument("key")
@click.pass_obj
@_guard
def blocklist_enable(session: Session, key: str) -> None:
    category = changes.set_category(session.context(), key, True)
    click.echo(f"{category['name']} enabled")


@blocklist.command("disable")
@click.argument("key")
@click.pass_obj
@_guard
def blocklist_disable(session: Session, key: str) -> None:
    category = changes.set_category(session.context(), key, False)
    click.echo(f"{category['name']} disabled")


@blocklist.command("update")
@click.pass_obj
@_guard
def blocklist_update(session: Session) -> None:
    """Download the real threat feeds (bind mode) and republish the firewall zones."""
    result = changes.sync_feeds(session.context(), random.Random())
    names = sum(c["domain_count"] for c in result["categories"] if c["is_feed"])
    click.echo(f"Synced {result['synced']} threat feeds ({names:,} names)")
    if result["failed"]:
        click.echo(f"Not updated (previous list kept): {', '.join(result['failed'])}")


# --- DNSSEC ---------------------------------------------------------------------------------------

@cli.group("dnssec")
def dnssec_group() -> None:
    """DNSSEC state of the forward zone, and re-signing."""


def _dnssec_state(session: Session) -> dict:
    if session.cfg.mode == "demo":
        return {**(settings.get(session.conn, "dnssec") or {}), "simulated": True}
    return dnssec.read_state(session.cfg.bind, session.cfg.zone)


@dnssec_group.command("status")
@click.pass_obj
@_guard
def dnssec_status(session: Session) -> None:
    state = _dnssec_state(session)
    word = {True: "SIGNED", False: "UNSIGNED", None: "UNKNOWN"}[state.get("enabled")]
    click.echo(f"{session.cfg.zone}: {word}{' (simulated)' if state.get('simulated') else ''}")
    if state.get("enabled"):
        click.echo(_table(("ALGORITHM", "KSK", "ZSK", "SIGNED", "EXPIRES"),
                          [(state["algorithm"], state["ksk_tag"], state["zsk_tag"], _when(session, state["signed_at"]),
                            _when(session, state["expires_at"]))]))
        click.echo(f"DS: {state['ds_record']}")
    elif state.get("error"):
        click.echo(state["error"])


@dnssec_group.command("sign")
@click.pass_obj
@_guard
def dnssec_sign(session: Session) -> None:
    changes.sign_zone(session.context())
    click.echo(f"Re-signing of {session.cfg.zone} requested")


# --- queries, statistics and logs -----------------------------------------------------------------

@cli.command("test")
@click.argument("name")
@click.option("--type", "qtype", default="A", show_default=True)
@click.pass_obj
@_guard
def test_query(session: Session, name: str, qtype: str) -> None:
    """Resolve NAME the way a client would and explain the answer."""
    cfg = session.cfg
    request = resolver.parse_request(name, qtype, client_ip="127.0.0.1", now=now_ts())
    forwarders = settings.get(session.conn, "forwarders") or ["1.1.1.1"]
    result = resolver.run_query(session.conn, request, mode=cfg.mode, upstream=forwarders[0],
                                timeout=cfg.upstream_timeout, log=False, bind=cfg.bind)
    _print_result(result)


def _print_result(result: dict) -> None:
    word = STATUS_WORDS.get(result["status"], result["status"].upper())
    dnssec_flags = result["dnssec"]
    secure = "validated (AD)" if dnssec_flags["ad"] else "signed" if dnssec_flags["signed"] else "not signed"
    click.echo(f"{word}  {result['domain']} {result['type']}  ({result['response_ms']} ms)")
    click.echo(f"RCODE {result['rcode']} · answered by {result['served_by']} {result.get('server', '')} · {secure}")
    if result.get("error"):
        click.echo(result["error"])
    for answer in result["answers"]:
        click.echo(f"  {answer['name']}  {answer['ttl']}  {answer['type']}  {answer['value']}")
    policy = result["policy"]
    if policy["action"] == "blocked":
        category = (policy.get("category") or {}).get("name", "Other")
        click.echo(f"Policy: blocked by {policy['source_label']} - {policy['matched']} in {category} "
                   f"({policy['severity']}){'' if policy.get('enforced', True) else ' - not enforced by BIND yet'}")


@cli.command("stats")
@click.option("--range", "range_key", type=click.Choice(["24h", "7d"]), help="Totals for a range instead of today.")
@click.pass_obj
@_guard
def stats_command(session: Session, range_key: str | None) -> None:
    """The dashboard's numbers: today, or the last 24 hours / 7 days."""
    now, tz = now_ts(), get_zone(session.cfg.timezone)
    latency = "Avg response (est.)" if session.cfg.mode == "bind" else "Avg response"  # from BIND's statistics
    if range_key is None:
        s = stats.summary(session.conn, now, tz=tz)
        rows = [("Queries today", s["queries_today"]), ("Blocked", s["blocked_today"]),
                ("Allowed", f"{s['allowed_today']} ({s['allow_rate']}%)"),
                (latency, "-" if s["avg_response_ms"] is None else f"{s['avg_response_ms']} ms"),
                ("Cache hit rate", "-" if s["cache_hit_rate"] is None else f"{s['cache_hit_rate']}%")]
    else:
        k = stats.range_kpis(session.conn, range_start(range_key, now), now)
        rows = [("Queries", k["total"]), ("Blocked", f"{k['blocked']} ({k['block_rate']}%)"),
                ("Clients", k["clients"]), ("Domains", k["domains"]),
                (latency, "-" if k["avg_ms"] is None else f"{k['avg_ms']} ms"),
                ("Cache hit rate", "-" if k["cache_rate"] is None else f"{k['cache_rate']}%")]
    click.echo(_table(("METRIC", "VALUE"), rows))


def _log_rows(session: Session, rows: Iterable[dict]) -> list[tuple]:
    return [(_when(session, r["ts"]), r["client_ip"], r["domain"], r["qtype"], r["action"], r["category"] or "")
            for r in rows]


@cli.command("logs")
@click.option("--blocked", is_flag=True, help="Only blocked queries.")
@click.option("--limit", default=20, show_default=True, type=click.IntRange(1, 1000))
@click.option("--follow", is_flag=True, help="Keep printing new queries (Ctrl+C to stop).")
@click.pass_obj
@_guard
def logs_command(session: Session, blocked: bool, limit: int, follow: bool) -> None:
    """Recent queries from the query log (BIND's log in bind mode)."""
    rows = list(reversed(querylog.recent(session.conn, limit=limit, blocked_only=blocked)))
    click.echo(_table(("TIME", "CLIENT", "DOMAIN", "TYPE", "ACTION", "CATEGORY"), _log_rows(session, rows)))
    last_id = max((row["id"] for row in rows), default=0)
    while follow:
        time.sleep(FOLLOW_SECONDS)
        fresh = list(reversed(querylog.recent(session.conn, limit=1000, blocked_only=blocked, after_id=last_id)))
        for line in _log_rows(session, fresh):
            click.echo("  ".join(str(cell) for cell in line))
        last_id = max((row["id"] for row in fresh), default=last_id)


# --- BIND files -----------------------------------------------------------------------------------

def _require_bind(session: Session) -> Any:
    if session.cfg.mode != "bind" or session.bind is None:
        raise click.ClickException("This works in bind mode only (SENTINEL_MODE=bind on the DNS server)")
    return session.bind


@cli.command("check")
@click.pass_obj
@_guard
def check(session: Session) -> None:
    """Validate the configuration: named-checkconf / named-checkzone (bind) or the database (demo)."""
    integrity = session.conn.execute("PRAGMA integrity_check").fetchone()[0]
    click.echo(f"Database integrity: {integrity}")
    if session.cfg.mode != "bind":
        click.echo("Demo mode: BIND files are not used")
        return
    for line in _require_bind(session).check_all(session.cfg):
        click.echo(line or "OK")
    click.echo("BIND configuration and zones: OK")


@cli.command("sync")
@click.option("--no-reload", is_flag=True, help="Only write the files (first install, before named starts).")
@click.pass_obj
@_guard
def sync(session: Session, no_reload: bool) -> None:
    """Write every BIND file from the database (options, zones, response-policy zone)."""
    summary = _require_bind(session).publish_all(session.conn, session.cfg, now=now_ts(), reload=not no_reload)
    changed = ", ".join(summary["zones_changed"]) or "none"
    click.echo(f"Configuration {'updated' if summary['config_changed'] else 'unchanged'} · zones updated: {changed}"
               f" · response-policy zone: {summary['rpz_names']} names{'' if no_reload else ' · named reloaded'}")


if __name__ == "__main__":
    cli()
