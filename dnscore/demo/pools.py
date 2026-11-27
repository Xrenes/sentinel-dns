"""Domain and client pools used to simulate realistic lab traffic in demo mode.

Malware / phishing / adult names are fictional examples; ad, tracking and crypto-mining
domains are entries commonly found in public blocklists.
"""

POPULAR = (
    ("google.com", 60), ("www.google.com", 45), ("youtube.com", 40), ("i.ytimg.com", 25),
    ("facebook.com", 30), ("graph.facebook.com", 18), ("instagram.com", 22), ("whatsapp.net", 20),
    ("web.whatsapp.com", 14), ("microsoft.com", 18), ("login.microsoftonline.com", 16),
    ("windowsupdate.com", 12), ("github.com", 15), ("api.github.com", 10), ("stackoverflow.com", 9),
    ("wikipedia.org", 10), ("cloudflare.com", 8), ("amazon.com", 9), ("netflix.com", 8),
    ("apple.com", 7), ("icloud.com", 7), ("zoom.us", 6), ("slack.com", 5), ("discord.com", 6),
    ("chatgpt.com", 9), ("claude.ai", 8), ("daffodilvarsity.edu.bd", 12),
    ("elearn.daffodilvarsity.edu.bd", 8), ("bdnews24.com", 6), ("prothomalo.com", 6),
    ("linkedin.com", 6), ("reddit.com", 7), ("x.com", 6), ("spotify.com", 5), ("dropbox.com", 3),
    ("office.com", 8), ("outlook.office365.com", 9), ("teams.microsoft.com", 7),
    ("fonts.googleapis.com", 10), ("cdn.jsdelivr.net", 5), ("archive.ubuntu.com", 4),
    ("pypi.org", 3), ("registry.npmjs.org", 3), ("bing.com", 4), ("duckduckgo.com", 2),
    ("canva.com", 3), ("notion.so", 3),
)

INTERNAL_HOSTS = (("www", 10), ("mail", 6), ("files", 5), ("portal", 4), ("printer", 2), ("ns1", 1))
PTR_HOSTS = ("10", "20", "25", "30", "40", "101", "102", "103", "104", "105", "106")

CLIENTS = (
    ("192.168.56.101", 18), ("192.168.56.102", 15), ("192.168.56.103", 14), ("192.168.56.104", 12),
    ("192.168.56.105", 11), ("192.168.56.106", 9), ("192.168.56.107", 8), ("192.168.56.108", 7),
    ("192.168.56.109", 6), ("192.168.56.110", 5), ("192.168.56.111", 4), ("192.168.56.112", 3),
    ("192.168.56.20", 4), ("192.168.56.25", 2),
)

# Relative share of blocklisted lookups per category.
CATEGORY_TRAFFIC = {
    "advertising": 34, "tracking": 14, "social": 13, "malware": 9,
    "phishing": 6, "crypto": 4, "adult": 8, "gaming": 7,
}

SUBDOMAIN_PREFIXES = ("www", "cdn", "static", "api", "track", "ads", "m")

BLOCKLIST = {
    "advertising": (
        "doubleclick.net", "googlesyndication.com", "adservice.google.com", "ads.yahoo.com",
        "adnxs.com", "taboola.com", "outbrain.com", "popads.net", "criteo.com", "pubmatic.com",
        "rubiconproject.com",
    ),
    "tracking": (
        "scorecardresearch.com", "hotjar.com", "mixpanel.com", "app-measurement.com",
        "googletagmanager.com", "quantserve.com", "clarity.ms", "segment.io",
    ),
    "social": ("tiktok.com", "snapchat.com", "pinterest.com", "tumblr.com", "9gag.com"),
    "malware": (
        "malicious-site.com", "dropper-cdn.top", "trojan-update.xyz", "c2-beacon.biz",
        "fake-flashplayer.info", "ransom-payload.click", "botnet-relay.net", "evil-macro-docs.com",
    ),
    "phishing": (
        "phishing-bank.net", "secure-login-verify.info", "paypa1-account-check.com",
        "account-suspended-alert.top", "mailbox-quota-upgrade.xyz", "wallet-recovery-help.com",
    ),
    "crypto": ("crypto-miner.org", "coinhive.com", "coin-hive.com", "jsecoin.com", "webminepool.com"),
    "adult": ("hot-videos.xxx", "adult-cams.xxx", "nsfw-gallery.xxx", "dating-singles.xxx"),
    "gaming": (
        "roblox.com", "epicgames.com", "steampowered.com", "miniclip.com",
        "online-slots-win.net", "poker-bonus-club.top",
    ),
}

# (domain, action, category, note) created as administrator rules in demo mode.
CUSTOM_RULES = (
    ("tracking-ads.io", "block", "advertising", "Aggressive ad tracker seen on lab PCs"),
    ("free-movies-hd.top", "block", "other", "Piracy site reported by lab staff"),
    ("bitcoin-doubler.biz", "block", "crypto", "Investment scam"),
    ("googletagmanager.com", "allow", "other", "Required by the university portal"),
)
