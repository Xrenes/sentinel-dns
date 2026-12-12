"""Static metadata: blocklist categories, severities, detection sources and record types."""
from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low")
SOURCE_LABELS = {"feed": "Threat Intel", "policy": "Policy Rule"}
RECORD_TYPES = {
    "forward": ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"),
    "reverse": ("PTR", "NS"),
}
QUERY_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SOA", "SRV", "CAA", "DNSKEY", "DS")
PRIORITY_TYPES = ("MX", "SRV")  # rdata starts with the priority column


@dataclass(frozen=True)
class Category:
    key: str
    name: str
    color: str
    severity: str
    description: str
    feed: str
    demo_count: int = 0


CATEGORIES: tuple[Category, ...] = (
    Category("advertising", "Advertising", "#facc15", "low",
             "Ad networks and ad-serving domains", "StevenBlack Unified Hosts", 58_912),
    Category("tracking", "Tracking", "#22d3ee", "low",
             "Analytics, telemetry and behavioural trackers", "EasyPrivacy (Firebog)", 21_404),
    Category("social", "Social Media", "#c084fc", "low",
             "Social networks (lab policy category)", "StevenBlack · social", 3_118),
    Category("malware", "Malware", "#f87171", "high",
             "Malware distribution and command-and-control servers", "URLhaus via malware-filter", 18_233),
    Category("phishing", "Phishing", "#fb7185", "critical",
             "Credential-harvesting and fake login pages", "Phishing Army", 9_872),
    Category("crypto", "Cryptocurrency", "#fb923c", "medium",
             "In-browser crypto-mining and crypto scams", "NoCoin Filter List", 1_904),
    Category("adult", "Adult Content", "#f472b6", "medium",
             "Adult content (lab policy category)", "StevenBlack · porn", 46_551),
    Category("gaming", "Gaming", "#4ade80", "low",
             "Online gaming and gambling (lab policy category)", "StevenBlack · gambling", 4_219),
    Category("other", "Other", "#d1d5db", "low",
             "Custom block rules created by administrators", "Custom rules"),
)

CATEGORY_BY_KEY = {category.key: category for category in CATEGORIES}
FEED_CATEGORIES = tuple(c.key for c in CATEGORIES if c.key != "other")


def get_category(key: str | None) -> Category:
    return CATEGORY_BY_KEY.get(key or "other", CATEGORY_BY_KEY["other"])


def category_view(key: str | None) -> dict[str, str]:
    category = get_category(key)
    return {"key": category.key, "name": category.name, "color": category.color}



@dataclass(frozen=True)
class Service:
    key: str
    name: str
    category: str
    domains: tuple[str, ...]


# Ready-made domain lists for one-click blocking. DNS sees only server names, so a service is blocked whole:
# a part of an app (e.g. Facebook Reels) shares its servers with the rest of the app and cannot be singled out.
SERVICES: tuple[Service, ...] = (
    Service("facebook", "Facebook & Messenger", "social",
            ("facebook.com", "fb.com", "fbcdn.net", "facebook.net", "fbsbx.com", "messenger.com", "m.me")),
    Service("instagram", "Instagram", "social", ("instagram.com", "cdninstagram.com", "ig.me")),
    Service("tiktok", "TikTok", "social",
            ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "byteoversea.com", "ibytedtos.com",
             "musical.ly")),
    Service("youtube", "YouTube", "social",
            ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com",
             "youtubei.googleapis.com")),
    Service("whatsapp", "WhatsApp", "social", ("whatsapp.com", "whatsapp.net", "wa.me")),
    Service("telegram", "Telegram", "social", ("telegram.org", "t.me", "telegram.me")),
    Service("snapchat", "Snapchat", "social", ("snapchat.com", "sc-cdn.net", "snapkit.com", "snap-dev.net")),
    Service("x", "X (Twitter)", "social", ("x.com", "twitter.com", "twimg.com", "t.co")),
    Service("reddit", "Reddit", "social", ("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com")),
    Service("discord", "Discord", "social",
            ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")),
    Service("netflix", "Netflix", "other",
            ("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net")),
    Service("twitch", "Twitch", "gaming", ("twitch.tv", "ttvnw.net", "jtvnw.net")),
    Service("roblox", "Roblox", "gaming", ("roblox.com", "rbxcdn.com")),
    Service("steam", "Steam", "gaming",
            ("steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com")),
)
SERVICE_BY_KEY = {service.key: service for service in SERVICES}
