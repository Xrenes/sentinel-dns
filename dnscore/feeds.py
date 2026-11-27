"""Public threat feeds (bind mode): download each blocklist category's lists and store their domains.

Each feed category of dnscore.catalog names its real source here. Downloads are HTTPS only and
size-capped, and every name is validated, so a broken or hostile feed cannot inject anything into
BIND's policy zone. A category whose downloads all fail, or contain no names, keeps its previous list.
BIND's feeds zone is generated from what is stored (dnscore.bind.render.feed_entries).
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import sqlite3
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from .errors import ValidationError
from .repositories import policies, settings
from .validators import normalize_domain

STATUS_KEY = "feed_status"
FETCH_TIMEOUT = 60.0
MAX_FEED_BYTES = 32 << 20
MAX_DOMAINS_PER_CATEGORY = 250_000  # keeps the feeds zone loadable on a small lab VM
USER_AGENT = "SentinelDNS/1.0 (lab DNS firewall)"
_PLAIN_NAME = re.compile(r"(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))+")
_PRIVATE_SUFFIXES = (".local", ".localdomain", ".localhost", ".arpa")

Fetch = Callable[[str], str]


class FeedError(Exception):
    """A feed that cannot be used: a refused URL or an oversized download."""


@dataclass(frozen=True)
class FeedSource:
    name: str
    url: str
    fmt: str  # "hosts" (an address, then names) or "domains" (one name per line)


@dataclass(frozen=True)
class CategoryResult:
    category: str
    ok: bool
    count: int
    error: str = ""


_STEVENBLACK = "https://raw.githubusercontent.com/StevenBlack/hosts/master"
SOURCES: Mapping[str, tuple[FeedSource, ...]] = {
    "advertising": (FeedSource("StevenBlack Unified Hosts", f"{_STEVENBLACK}/hosts", "hosts"),),
    "tracking": (FeedSource("EasyPrivacy (Firebog)", "https://v.firebog.net/hosts/Easyprivacy.txt", "domains"),),
    "social": (FeedSource("StevenBlack · social", f"{_STEVENBLACK}/alternates/social-only/hosts", "hosts"),),
    "malware": (FeedSource("URLhaus via malware-filter",
                           "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "hosts"),),
    "phishing": (FeedSource("Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt",
                            "domains"),),
    "crypto": (FeedSource("NoCoin Filter List",
                          "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
                          "hosts"),),
    "adult": (FeedSource("StevenBlack · porn", f"{_STEVENBLACK}/alternates/porn-only/hosts", "hosts"),),
    "gaming": (FeedSource("StevenBlack · gambling", f"{_STEVENBLACK}/alternates/gambling-only/hosts", "hosts"),),
}


def download(url: str, *, timeout: float = FETCH_TIMEOUT, limit: int = MAX_FEED_BYTES) -> str:
    """GET a feed over HTTPS; anything larger than `limit` bytes is refused."""
    if not url.startswith("https://"):
        raise FeedError(f"Only HTTPS feeds are allowed, not {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - HTTPS only, checked above
        body = response.read(limit + 1)
    if len(body) > limit:
        raise FeedError(f"{url} is larger than {limit:,} bytes")
    return body.decode("utf-8", errors="replace")


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    return True


def _domain(token: str) -> str | None:
    """A public, fully qualified name from a feed token, or None (addresses, local names, garbage)."""
    name = token.strip().lower().rstrip(".").removeprefix("*.")
    if not name or name.endswith(_PRIVATE_SUFFIXES) or _is_address(name):
        return None
    if not _PLAIN_NAME.fullmatch(name):
        try:
            name = normalize_domain(name)  # internationalised names become punycode
        except ValidationError:
            return None
    return name if "." in name else None


def parse(text: str, fmt: str) -> list[str]:
    """Domain names in a hosts file ("0.0.0.0 name …") or a plain list (one name per line)."""
    names = []
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        tokens = fields[1:] if fmt == "hosts" else fields[:1]
        names.extend(name for name in map(_domain, tokens) if name)
    return names


def _download_category(sources: Sequence[FeedSource], fetch: Fetch) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    errors: list[str] = []
    for source in sources:
        try:
            found = parse(fetch(source.url), source.fmt)
        except (OSError, ValueError, http.client.HTTPException, FeedError) as error:
            errors.append(f"{source.name}: {error}")
            continue
        if not found:
            errors.append(f"{source.name}: no domain names in the download")
        names.update(found)
    return names, errors


def _sync_category(conn: sqlite3.Connection, category: str, sources: Sequence[FeedSource], *, now: int,
                   fetch: Fetch, limit: int) -> CategoryResult:
    names, errors = _download_category(sources, fetch)
    error = "; ".join(errors)
    if not names:  # nothing usable arrived: keep the list the firewall already enforces
        kept = conn.execute("SELECT COUNT(*) FROM blocklist WHERE category = ?", (category,)).fetchone()[0]
        return CategoryResult(category, False, kept, error)
    count = policies.replace_category_list(conn, category, sorted(names)[:limit], now=now)
    return CategoryResult(category, True, count, error)


def sync(conn: sqlite3.Connection, *, now: int, fetch: Fetch = download,
         sources: Mapping[str, Sequence[FeedSource]] = SOURCES,
         limit: int = MAX_DOMAINS_PER_CATEGORY) -> tuple[CategoryResult, ...]:
    """Download every category's feeds and replace its stored list; one result per category."""
    results = tuple(_sync_category(conn, category, category_sources, now=now, fetch=fetch, limit=limit)
                    for category, category_sources in sources.items())
    settings.put(conn, STATUS_KEY, {result.category: {"ok": result.ok, "count": result.count,
                                                      "error": result.error, "at": now} for result in results})
    return results
