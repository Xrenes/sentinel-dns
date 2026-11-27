"""bind mode: turn BIND's query / rpz log into query_log rows (docs/BIND_INTEGRATION.md section 5).

One log channel receives the "queries" and "rpz" categories (print-time, print-category and
print-severity yes). A query line becomes an allowed row; the rpz rewrite BIND logs for the same client,
name and type turns that row into a blocked one. Names the ML detector flags are added to the blocklist,
so the next lookup is blocked by BIND once the response-policy zone is republished.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import astuple, dataclass
from datetime import datetime
from pathlib import Path

from .. import db
from ..catalog import get_category, ml_severity
from ..ml import score_domain
from ..policy import PolicySnapshot, evaluate
from ..privacy import anonymize_ip
from ..repositories import policies, querylog, settings

logger = logging.getLogger(__name__)

CURSOR_KEY = "bind_log_cursor"
CHUNK_BYTES = 1 << 20  # at most 1 MiB of log per poll
MATCH_WINDOW = 5  # seconds between a query line and the rpz rewrite of the same query
PUBLISH_EVERY = 30  # seconds between response-policy republishes for new ML detections
LOG_EVERY = 300  # a failing poll repeats its stack trace only every LOG_EVERY failures
MAX_NAME = 254
MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
BLOCKING = frozenset({"NXDOMAIN", "NODATA", "DROP", "LOCAL-DATA", "CNAME"})
POLICIES = BLOCKING | {"PASSTHRU", "TCP-ONLY", "NO-OP"}
ANSWERED = frozenset({"NODATA", "LOCAL-DATA", "CNAME"})  # rewritten, but still NOERROR

_LINE = re.compile(
    r"(?P<stamp>\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?)"
    r" (?P<category>queries|rpz|rpz-passthru): \w+: client @0x[0-9a-fA-F]+"
    r" (?P<client>[0-9A-Fa-f.:]+)#\d+(?:/key \S+)? \((?P<asked>[^()\s]*)\): (?:view \S+: )?(?P<message>.*)"
)
_QUERY = re.compile(r"query: (?P<name>\S+) \S+ (?P<qtype>\S+) \S+")
_REWRITE = re.compile(r"rpz \S+ (?P<policy>[A-Za-z-]+) rewrite (?P<name>[^/\s]+)/(?P<qtype>[^/\s]+)/[^/\s]+ via \S+")


@dataclass(frozen=True)
class QueryLine:
    ts: int
    client_ip: str
    domain: str
    qtype: str


@dataclass(frozen=True)
class RpzRewrite:
    ts: int
    client_ip: str
    domain: str  # the name the client asked for
    matched: str  # the name that triggered the policy (differs when a CNAME leads into a blocked name)
    qtype: str
    policy: str

    @property
    def blocks(self) -> bool:
        return self.policy in BLOCKING

    @property
    def rcode(self) -> str:
        return "NOERROR" if self.policy in ANSWERED else "NXDOMAIN"


@dataclass(frozen=True)
class IngestResult:
    queries: int = 0
    blocked: int = 0
    skipped: int = 0
    ml_listed: int = 0

    def __add__(self, other: IngestResult) -> IngestResult:
        return IngestResult(*(mine + theirs for mine, theirs in zip(astuple(self), astuple(other))))


def _timestamp(stamp: str) -> int | None:
    """print-time: BIND's local "25-Oct-2026 15:03:07.120" or ISO 8601 (iso8601 / iso8601-utc)."""
    try:
        if "T" in stamp:
            return int(datetime.fromisoformat(stamp).timestamp())
        day, month, rest = stamp.split("-", 2)
        year, clock = rest.split(" ")
        hour, minute, second = clock.split(":")
        moment = datetime(int(year), MONTHS[month.title()], int(day), int(hour), int(minute), int(float(second)))
        return int(moment.timestamp())
    except (ValueError, KeyError):
        return None


def _client(text: str) -> str | None:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)  # ::ffff:192.0.2.1 is an IPv4 client
    return str(mapped or address)


def _name(text: str) -> str | None:
    """Query names are ASCII in BIND's log (other bytes are escaped as \\DDD); anything else is not ours."""
    if not text or len(text) > MAX_NAME or not text.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in text):
        return None
    lowered = text.lower()
    return lowered if lowered == "." else lowered.rstrip(".")


def _query(message: str, ts: int, client: str) -> QueryLine | None:
    match = _QUERY.match(message)
    name = _name(match["name"]) if match else None
    return QueryLine(ts=ts, client_ip=client, domain=name, qtype=match["qtype"].upper()) if name else None


def _rewrite(message: str, ts: int, client: str, asked: str) -> RpzRewrite | None:
    match = _REWRITE.match(message)
    if match is None or match["policy"].upper() not in POLICIES:
        return None
    domain, matched = _name(asked), _name(match["name"])
    if domain is None or matched is None:
        return None
    return RpzRewrite(ts=ts, client_ip=client, domain=domain, matched=matched, qtype=match["qtype"].upper(),
                      policy=match["policy"].upper())


def parse_line(line: str) -> QueryLine | RpzRewrite | None:
    """A query or rpz-rewrite line written by BIND 9.18 / 9.20, or None for anything else."""
    match = _LINE.fullmatch(line.strip())
    if match is None:
        return None
    ts, client = _timestamp(match["stamp"]), _client(match["client"])
    if ts is None or client is None:
        return None
    if match["category"] == "queries":
        return _query(match["message"], ts, client)
    return _rewrite(match["message"], ts, client, match["asked"])


def _labels(snapshot: PolicySnapshot, name: str, client: str | None = None) -> tuple[str, str, str, float | None]:
    """category, source, severity and confidence of a name BIND blocked (for this client), from Sentinel's policy."""
    ml = score_domain(name)
    decision = evaluate(snapshot, name, ml, client)
    if decision.category == "ml":  # listed by the ML detector (auto-block) or flagged now
        return "ml", "ml", ml_severity(ml.score), ml.score
    if decision.blocked:
        return decision.category, decision.source, decision.severity, None
    return "other", "policy", get_category("other").severity, None


def _store_block(conn: sqlite3.Connection, event: RpzRewrite, client: str, snapshot: PolicySnapshot) -> None:
    category, source, severity, confidence = _labels(snapshot, event.matched, event.client_ip)
    labels = (event.rcode, category, source, severity, confidence)
    if querylog.block_logged_query(conn, client_ip=client, domain=event.domain, qtype=event.qtype,
                                   since=event.ts - MATCH_WINDOW, until=event.ts + 1, labels=labels):
        return
    querylog.add_logged_query(conn, (event.ts, client, event.domain, event.qtype, "blocked", event.rcode, 0, 0.0,
                                     category, source, severity, confidence))


def _ml_candidate(snapshot: PolicySnapshot, domain: str) -> bool:
    """A name only the ML detector would block (not local, not allow-listed, not on any list yet)."""
    if domain in snapshot.blocklist:
        return False
    decision = evaluate(snapshot, domain)
    return decision.blocked and decision.source == "ml"


def ingest_lines(conn: sqlite3.Connection, lines: Iterable[str], *, snapshot: PolicySnapshot,
                 anonymize: bool) -> IngestResult:
    """Store a batch of BIND log lines in one transaction; returns what happened."""
    counts = {"queries": 0, "blocked": 0, "skipped": 0}
    flagged: dict[str, None] = {}  # ordered set
    with conn:
        for line in lines:
            event = parse_line(line) if line.strip() else None
            if event is None:
                counts["skipped"] += bool(line.strip())
                continue
            client = anonymize_ip(event.client_ip) if anonymize else event.client_ip
            if isinstance(event, QueryLine):
                querylog.add_logged_query(conn, (event.ts, client, event.domain, event.qtype, "allowed", "NOERROR",
                                                 0, 0.0, None, None, None, None))
                counts["queries"] += 1
                if event.domain not in flagged and _ml_candidate(snapshot, event.domain):
                    flagged[event.domain] = None
            elif event.blocks:
                _store_block(conn, event, client, snapshot)
                counts["blocked"] += 1
    if flagged:
        policies.seed_blocklist(conn, {"ml": list(flagged)})
    return IngestResult(**counts, ml_listed=len(flagged))


def _start_offset(cursor: object, size: int, inode: int) -> int:
    """Where to resume; 0 after rotation (new inode), truncation (shorter file) or a damaged cursor."""
    if not isinstance(cursor, dict):
        return 0
    offset, known = cursor.get("offset"), cursor.get("inode")
    if not isinstance(offset, int) or not isinstance(known, int) or offset < 0:
        return 0
    return offset if known == inode and offset <= size else 0


class BindLogIngestor:
    """Background thread that follows BIND's query log and stores it (bind mode with background jobs)."""

    def __init__(self, db_path: Path, log_file: Path, *, interval: float = 2.0,
                 on_blocklist_change: Callable[[], None] | None = None, chunk_bytes: int = CHUNK_BYTES,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._db_path = db_path
        self._log_file = log_file
        self._interval = interval
        self._on_blocklist_change = on_blocklist_change
        self._chunk_bytes = chunk_bytes
        self._clock = clock
        self._pending = False
        self._last_publish: float | None = None
        self._skipping = False  # inside a line longer than a whole chunk
        self._warned_missing = False
        self._failures = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-bind-log", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def poll(self, conn: sqlite3.Connection) -> IngestResult:
        """Read what BIND appended since the last poll, store it and publish ML detections when due."""
        lines, cursor = self._read(conn)
        result = IngestResult()
        if lines:
            anonymize = bool(settings.get(conn, "anonymize_clients"))
            result = ingest_lines(conn, lines, snapshot=policies.load_snapshot(conn), anonymize=anonymize)
        if cursor is not None:
            settings.put(conn, CURSOR_KEY, cursor)
        if result.ml_listed:
            self._pending = True
        self._publish_if_due()
        return result

    def _read(self, conn: sqlite3.Connection) -> tuple[list[str], dict | None]:
        try:
            info = self._log_file.stat()
        except FileNotFoundError:
            if not self._warned_missing:
                logger.warning("BIND query log %s does not exist (yet) - is querylog enabled?", self._log_file)
                self._warned_missing = True
            return [], None
        self._warned_missing = False
        offset = _start_offset(settings.get(conn, CURSOR_KEY), info.st_size, info.st_ino)
        with self._log_file.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read(self._chunk_bytes)
        consumed, lines = self._complete_lines(chunk)
        return lines, {"inode": info.st_ino, "offset": offset + consumed}

    def _complete_lines(self, chunk: bytes) -> tuple[int, list[str]]:
        """Bytes consumed and the complete lines in a chunk; a line still being written waits for the next poll."""
        start = 0
        if self._skipping:
            newline = chunk.find(b"\n")
            if newline < 0:
                return len(chunk), []
            start, self._skipping = newline + 1, False
        end = chunk.rfind(b"\n")
        if end < start:
            if start == 0 and len(chunk) == self._chunk_bytes:  # one line longer than a chunk: drop it
                self._skipping = True
                return len(chunk), []
            return start, []
        return end + 1, chunk[start:end].decode("utf-8", errors="replace").split("\n")

    def _publish_if_due(self) -> None:
        if not self._pending or self._on_blocklist_change is None:
            return
        now = self._clock()
        if self._last_publish is not None and now - self._last_publish < PUBLISH_EVERY:
            return
        self._last_publish = now
        try:
            self._on_blocklist_change()
        except Exception:  # keep the detections pending and try again later
            logger.exception("Publishing new ML detections to BIND failed; retrying in %ss", PUBLISH_EVERY)
            return
        self._pending = False

    def _safe_poll(self, conn: sqlite3.Connection) -> None:
        try:
            self.poll(conn)
        except Exception:  # never let a bad line or a locked database kill the thread
            self._failures += 1
            if self._failures == 1 or self._failures % LOG_EVERY == 0:
                logger.exception("Reading BIND's query log failed (%s in a row); retrying", self._failures)
            return
        self._failures = 0

    def _run(self) -> None:
        conn = db.connect(self._db_path)
        try:
            while True:
                self._safe_poll(conn)
                if self._stop.wait(self._interval):
                    break
        finally:
            conn.close()
