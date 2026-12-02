"""Where a piece of information came from, in categories an analyst and a principal recognise
(social media, news, breach lists, data brokers, relatives...). Used by the UI for colour coding.

Classification uses the collector that produced an observation and, for pages and search
results, the host of the source URL. Host lists are heuristics: an unknown news site shows as
a web page, never the other way round.
"""
from __future__ import annotations

from urllib.parse import urlsplit

# key: (label, colour). Colours chosen to stay distinguishable on light and dark backgrounds.
CATEGORIES: dict[str, tuple[str, str]] = {
    "seed": ("Known selector (seed)", "#0f172a"),
    "social": ("Social media / profiles", "#2563eb"),
    "registration": ("Account registrations", "#0891b2"),
    "breach": ("Breach lists (HIBP)", "#dc2626"),
    "broker": ("Data brokers", "#d97706"),
    "news": ("News / media", "#7c3aed"),
    "web": ("Web pages", "#059669"),
    "search": ("Search results", "#65a30d"),
    "archive": ("Web archive", "#78716c"),
    "infrastructure": ("Domains / certificates", "#475569"),
    "phone": ("Phone / carrier", "#ea580c"),
    "photo": ("Photos / image metadata", "#db2777"),
    "associate": ("Relatives / associates", "#9333ea"),
    "derived": ("Derived", "#94a3b8"),
    "investigator": ("Investigator (agent)", "#0d9488"),
}

COLLECTOR_CATEGORY = {
    "maigret": "social", "holehe": "registration", "hibp": "breach", "pdl": "broker", "twilio": "phone",
    "crtsh": "infrastructure", "bbot": "infrastructure", "wayback": "archive", "search": "search",
    "planner": "search", "image": "photo", "exif": "photo", "derive": "derived",
    "page": "web", "llm_extract": "web", "agent": "investigator",
}
# Collectors whose category depends on the page they read.
HOST_SENSITIVE = {"page", "llm_extract", "agent", "search"}

SOCIAL_HOSTS = {
    "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "tiktok.com", "youtube.com",
    "reddit.com", "pinterest.com", "snapchat.com", "tumblr.com", "github.com", "gitlab.com", "medium.com",
    "bsky.app", "threads.net", "mastodon.social", "flickr.com", "vimeo.com", "twitch.tv", "discord.com",
    "telegram.me", "t.me", "vk.com", "weibo.com", "quora.com", "soundcloud.com", "spotify.com", "strava.com",
    "goodreads.com", "letterboxd.com", "dribbble.com", "behance.net", "patreon.com", "substack.com",
    "about.me", "linktr.ee", "keybase.io", "steamcommunity.com", "deviantart.com", "imgur.com",
}
NEWS_HOSTS = {
    "nytimes.com", "washingtonpost.com", "wsj.com", "usatoday.com", "latimes.com", "chicagotribune.com",
    "bostonglobe.com", "theguardian.com", "bbc.co.uk", "bbc.com", "reuters.com", "apnews.com", "bloomberg.com",
    "cnn.com", "nbcnews.com", "cbsnews.com", "abcnews.go.com", "foxnews.com", "npr.org", "politico.com",
    "axios.com", "forbes.com", "businessinsider.com", "cnbc.com", "ft.com", "economist.com", "time.com",
    "newsweek.com", "theatlantic.com", "newyorker.com", "vox.com", "huffpost.com", "thehill.com",
    "independent.co.uk", "telegraph.co.uk", "dailymail.co.uk", "aljazeera.com", "patch.com", "sfgate.com",
    "statesman.com", "dallasnews.com", "houstonchronicle.com", "seattletimes.com", "denverpost.com",
    "miamiherald.com", "startribune.com", "inquirer.com", "nypost.com", "techcrunch.com", "theverge.com",
    "wired.com", "arstechnica.com", "yahoo.com", "msn.com",
}
_NEWS_WORDS = ("news", "times", "tribune", "herald", "gazette", "chronicle", "journal", "post-", "courier",
               "observer", "dispatch", "sentinel", "examiner", "register", "bulletin")


# Platform icons bundled with the UI (Simple Icons, CC0): host -> icon slug.
HOST_ICON = {
    "instagram.com": "instagram", "facebook.com": "facebook", "fb.com": "facebook", "twitter.com": "x", "x.com": "x",
    "tiktok.com": "tiktok", "youtube.com": "youtube", "youtu.be": "youtube", "reddit.com": "reddit",
    "github.com": "github", "threads.net": "threads", "threads.com": "threads", "bsky.app": "bluesky",
    "snapchat.com": "snapchat", "pinterest.com": "pinterest", "haveibeenpwned.com": "haveibeenpwned",
    "wikipedia.org": "wikipedia", "archive.org": "internetarchive", "chess.com": "chessdotcom",
    "lichess.org": "lichess", "strava.com": "strava", "spotify.com": "spotify", "discord.com": "discord",
    "discord.gg": "discord", "telegram.me": "telegram", "t.me": "telegram", "twitch.tv": "twitch",
    "medium.com": "medium", "substack.com": "substack", "mastodon.social": "mastodon", "tumblr.com": "tumblr",
    "flickr.com": "flickr", "vimeo.com": "vimeo", "soundcloud.com": "soundcloud", "gitlab.com": "gitlab",
    "steamcommunity.com": "steam", "keybase.io": "keybase", "linktr.ee": "linktree", "patreon.com": "patreon",
    "behance.net": "behance", "dribbble.com": "dribbble", "deviantart.com": "deviantart", "imgur.com": "imgur",
    "goodreads.com": "goodreads", "letterboxd.com": "letterboxd", "quora.com": "quora", "vk.com": "vk",
    "whatsapp.com": "whatsapp", "wa.me": "whatsapp", "gravatar.com": "gravatar", "wordpress.com": "wordpress",
    "etsy.com": "etsy", "ebay.com": "ebay", "venmo.com": "venmo", "paypal.com": "paypal", "paypal.me": "paypal",
    "cash.app": "cashapp",
}
# Platforms with no bundled logo get a lettered badge instead (e.g. LinkedIn asked Simple Icons to remove theirs).
HOST_BADGE = {"linkedin.com": "in"}
COLLECTOR_ICON = {"hibp": "haveibeenpwned", "wayback": "internetarchive"}


def host_of(url: str | None) -> str:
    try:
        h = (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""
    return h[4:] if h.startswith("www.") else h


def _match(host: str, hosts: set[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def host_category(url: str | None) -> str | None:
    h = host_of(url)
    if not h:
        return None
    if _match(h, SOCIAL_HOSTS):
        return "social"
    if _match(h, NEWS_HOSTS) or any(w in h.split(".")[0] for w in _NEWS_WORDS):
        return "news"
    return None


def observation_category(collector: str, source_url: str | None, entity_value: str | None = None) -> str:
    base = COLLECTOR_CATEGORY.get(collector, "web")
    if collector in HOST_SENSITIVE:
        # A search result's category is where it points; a page finding's is the page it was on.
        url = entity_value if collector == "search" else source_url
        return host_category(url) or base
    return base


def _host_key(host: str, table: dict) -> str | None:
    parts = host.split(".")
    for i in range(len(parts) - 1):  # m.facebook.com -> facebook.com; en.wikipedia.org -> wikipedia.org
        key = ".".join(parts[i:])
        if key in table:
            return table[key]
    return None


def source_icon(ent, observations) -> dict:
    """How the UI should mark where an item was found: a platform icon, a lettered badge, or nothing
    (the UI then draws a generic glyph for the item's type and category)."""
    urls = []
    if ent["etype"] in ("Account", "URL"):
        urls.append(ent["value"])
    urls += [o["source_url"] for o in observations if o["source_url"]]
    for u in urls:
        h = host_of(u)
        if not h:
            continue
        icon = _host_key(h, HOST_ICON)
        if icon:
            return {"icon": icon, "host": h}
        badge = _host_key(h, HOST_BADGE)
        if badge:
            return {"badge": badge, "host": h}
    for o in observations:
        if o["collector"] in COLLECTOR_ICON:
            return {"icon": COLLECTOR_ICON[o["collector"]], "host": None}
    return {"host": host_of(urls[0]) if urls else None}


def entity_category(ent, observations, associate=None) -> tuple[str, list[str]]:
    """(primary category, all categories) for an entity."""
    cats: list[str] = []
    for o in observations:
        c = observation_category(o["collector"], o["source_url"], ent["value"])
        if c not in cats:
            cats.append(c)
    if ent["etype"] == "Account" and host_category(ent["value"]) == "social" and "social" not in cats:
        cats.insert(0, "social")
    if ent["is_subject"]:
        return "seed", ["seed"] + cats
    if associate is not None:
        return "associate", ["associate"] + cats
    if ent["etype"] == "Breach":
        return "breach", cats or ["breach"]
    priority = ["breach", "broker", "news", "social", "registration", "phone", "photo", "web", "investigator",
                "archive", "search", "infrastructure", "derived"]
    primary = next((p for p in priority if p in cats), cats[0] if cats else "derived")
    return primary, cats
