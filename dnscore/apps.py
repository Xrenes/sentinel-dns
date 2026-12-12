"""Which app a looked-up name belongs to, and roughly how long a device used each app. Pure functions.

DNS only sees server names, never the app itself. Names are grouped by the ready-made services
(catalog.SERVICES, which also have a block button) and a few common platforms; any other name is grouped by its
site, the registered domain ("news.bbc.co.uk" -> "bbc.co.uk"). The time is an estimate from lookup times only:
lookups of one app less than SESSION_GAP_MINUTES apart count as one stretch of use.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .catalog import SERVICES

SESSION_GAP_MINUTES = 5  # devices cache answers for a few minutes, so an app in use looks up at least this often
TOP_DOMAINS = 5

# Platforms worth naming although they have no block button (catalog.SERVICES come first and win).
EXTRA_APPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("google", "Google", ("google.com", "google.com.bd", "gstatic.com", "googleapis.com", "gvt1.com", "gvt2.com",
                          "ggpht.com", "googleusercontent.com", "gmail.com", "android.com", "google-analytics.com",
                          "googletagmanager.com", "googlesyndication.com", "googleadservices.com", "doubleclick.net")),
    ("microsoft", "Microsoft & Windows", ("microsoft.com", "windows.com", "windowsupdate.com", "live.com", "msn.com",
                                          "bing.com", "office.com", "office.net", "microsoftonline.com", "outlook.com",
                                          "msftconnecttest.com", "msftncsi.com", "msedge.net", "skype.com",
                                          "onedrive.com", "sharepoint.com", "xboxlive.com", "azureedge.net")),
    ("apple", "Apple & iCloud", ("apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "cdn-apple.com",
                                 "aaplimg.com", "me.com")),
    ("amazon", "Amazon", ("amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com",
                          "primevideo.com", "cloudfront.net")),
    ("github", "GitHub", ("github.com", "githubusercontent.com", "githubassets.com", "github.io")),
    ("wikipedia", "Wikipedia", ("wikipedia.org", "wikimedia.org", "wiktionary.org")),
    ("spotify", "Spotify", ("spotify.com", "scdn.co", "spotifycdn.com")),
    ("zoom", "Zoom", ("zoom.us", "zoom.com")),
    ("chatgpt", "ChatGPT", ("openai.com", "chatgpt.com", "oaiusercontent.com")),
    ("claude", "Claude", ("claude.ai", "anthropic.com")),
    ("linkedin", "LinkedIn", ("linkedin.com", "licdn.com")),
)
# Two-label public suffixes, so "daffodilvarsity.edu.bd" is one site rather than all of "edu.bd".
SECOND_LEVEL = frozenset({
    "com.bd", "net.bd", "org.bd", "edu.bd", "ac.bd", "gov.bd", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
    "net.au", "org.au", "co.in", "net.in", "org.in", "ac.in", "gov.in", "co.jp", "ne.jp", "com.br", "com.cn",
    "com.sg", "com.my", "com.pk", "co.kr", "co.nz", "co.za", "com.tr", "com.mx", "com.ar", "com.sa", "com.eg",
})
REVERSE_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")


@dataclass(frozen=True)
class App:
    key: str  # a service or platform key, "site:<registered domain>", "local" or "reverse"
    name: str
    kind: str  # "app" (has a block button), "platform", "site", "local" or "reverse"
    service: str | None = None  # catalog.SERVICES key: the device page can block it in one click


_BY_SUFFIX: dict[str, App] = {}
for _service in SERVICES:
    for _domain in _service.domains:
        _BY_SUFFIX.setdefault(_domain, App(_service.key, _service.name, "app", _service.key))
for _key, _name, _domains in EXTRA_APPS:
    for _domain in _domains:
        _BY_SUFFIX.setdefault(_domain, App(_key, _name, "platform"))
APP_SUFFIXES: dict[str, tuple[str, ...]] = {}  # app key -> its domains (to filter a device's activity by app)
for _domain, _app in _BY_SUFFIX.items():
    APP_SUFFIXES[_app.key] = (*APP_SUFFIXES.get(_app.key, ()), _domain)


def site_of(name: str) -> str:
    """The registered domain of a name ("a.b.example.co.uk" -> "example.co.uk"); a one-label name stays itself."""
    labels = name.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_local(name: str, zones: Iterable[str]) -> bool:
    return any(name == zone or name.endswith("." + zone) for zone in zones)


def app_for(domain: str, local_zones: Iterable[str] = ()) -> App:
    """The app (or site) a name belongs to: the most specific listed parent wins, so "youtubei.googleapis.com"
    is YouTube although "googleapis.com" is Google."""
    name = domain.lower().rstrip(".")
    if name.endswith(REVERSE_SUFFIXES):
        return App("reverse", "Reverse lookups (address to name)", "reverse")
    zones = tuple(local_zones)
    if _is_local(name, zones):
        return App("local", f"This network ({', '.join(zones)})", "local")
    labels = name.split(".")
    for i in range(len(labels) - 1):
        app = _BY_SUFFIX.get(".".join(labels[i:]))
        if app is not None:
            return app
    site = site_of(name)
    return App(f"site:{site}", site, "site")


def estimate_minutes(minutes: Iterable[int]) -> int:
    """Minutes of use from the minutes (ts // 60) in which an app was looked up: lookups less than
    SESSION_GAP_MINUTES apart are one stretch, lasting from its first to its last lookup plus one minute."""
    total, start, last = 0, None, None
    for minute in sorted(set(minutes)):
        if last is not None and minute - last > SESSION_GAP_MINUTES:
            total += last - start + 1
            start = minute
        elif start is None:
            start = minute
        last = minute
    if last is not None:
        total += last - start + 1
    return total


def group_apps(rows: Iterable[tuple[str, int, int, int, int]], local_zones: Iterable[str] = ()) -> list[dict]:
    """One entry per app from (domain, minute, lookups, blocked, last ts) rows, busiest first.

    Only allowed lookups count towards the time: a blocked app was not used."""
    zones = tuple(local_zones)
    groups: dict[str, dict] = {}
    for domain, minute, lookups, blocked, last in rows:
        app = app_for(domain, zones)
        group = groups.setdefault(app.key, {"app": app, "lookups": 0, "blocked": 0, "last_seen": 0,
                                            "minutes": set(), "domains": {}})
        group["lookups"] += lookups
        group["blocked"] += blocked or 0
        group["last_seen"] = max(group["last_seen"], last)
        if lookups > (blocked or 0):
            group["minutes"].add(minute)
        group["domains"][domain] = group["domains"].get(domain, 0) + lookups
    result = []
    for group in groups.values():
        app, domains = group["app"], group["domains"]
        top = sorted(domains.items(), key=lambda item: (-item[1], item[0]))[:TOP_DOMAINS]
        result.append({
            "key": app.key, "name": app.name, "kind": app.kind, "service": app.service,
            "lookups": group["lookups"], "blocked": group["blocked"], "last_seen": group["last_seen"],
            "minutes": estimate_minutes(group["minutes"]), "domain_count": len(domains),
            "domains": [{"domain": domain, "count": count} for domain, count in top],
        })
    result.sort(key=lambda entry: (-entry["minutes"], -entry["lookups"], entry["name"]))
    return result


def app_filter(key: str, local_zones: Iterable[str] = ()) -> tuple[str, ...] | None:
    """The name suffixes that make up an app (for filtering a device's lookups); None for an unknown key."""
    if key in APP_SUFFIXES:
        return APP_SUFFIXES[key]
    if key.startswith("site:") and "." in key:
        return (key[5:],)
    if key == "local":
        return tuple(local_zones) or None
    if key == "reverse":
        return tuple(suffix.lstrip(".") for suffix in REVERSE_SUFFIXES)
    return None
