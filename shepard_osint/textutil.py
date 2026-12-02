"""HTML to text and deterministic selector extraction (no LLM, fully grounded)."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

EMAIL_IN_TEXT = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![\w-])")
# International-format numbers only: national formats are too ambiguous to extract blind.
PHONE_IN_TEXT = re.compile(r"(?<![\w+])\+\d[\d ().-]{7,18}\d(?!\d)")

# Profile URL shapes worth turning into Account entities.
PROFILE_HOSTS = {
    "github.com": r"^/[A-Za-z0-9-]{1,39}/?$",
    "gitlab.com": r"^/[A-Za-z0-9_.-]{1,255}/?$",
    "twitter.com": r"^/[A-Za-z0-9_]{1,15}/?$",
    "x.com": r"^/[A-Za-z0-9_]{1,15}/?$",
    "instagram.com": r"^/[A-Za-z0-9_.]{1,30}/?$",
    "www.instagram.com": r"^/[A-Za-z0-9_.]{1,30}/?$",
    "linkedin.com": r"^/in/[^/]+/?$",
    "www.linkedin.com": r"^/in/[^/]+/?$",
    "facebook.com": r"^/[A-Za-z0-9.]{5,}/?$",
    "www.facebook.com": r"^/[A-Za-z0-9.]{5,}/?$",
    "tiktok.com": r"^/@[A-Za-z0-9_.]{2,24}/?$",
    "www.tiktok.com": r"^/@[A-Za-z0-9_.]{2,24}/?$",
    "youtube.com": r"^/(@[A-Za-z0-9_.-]{3,30}|c/[^/]+|channel/[^/]+)/?$",
    "www.youtube.com": r"^/(@[A-Za-z0-9_.-]{3,30}|c/[^/]+|channel/[^/]+)/?$",
    "reddit.com": r"^/(u|user)/[A-Za-z0-9_-]{3,20}/?$",
    "www.reddit.com": r"^/(u|user)/[A-Za-z0-9_-]{3,20}/?$",
    "medium.com": r"^/@[A-Za-z0-9_.]{1,50}/?$",
    "bsky.app": r"^/profile/[^/]+/?$",
}
_NOT_PROFILE = {"login", "signup", "share", "intent", "home", "explore", "settings", "about", "help", "search",
                "privacy", "terms", "sharer", "hashtag", "watch", "features", "pricing", "topics"}


class _Extractor(HTMLParser):
    SKIP = {"script", "style", "noscript", "template", "svg"}
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "header",
             "footer", "td", "th", "dd", "dt", "blockquote", "pre", "address"}

    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base, self.parts, self.links, self.images, self.title = base, [], [], [], ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in self.SKIP:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"].strip()))
        elif tag == "img" and a.get("src"):
            self.images.append(urljoin(self.base, a["src"].strip()))
        elif tag == "meta" and a.get("property") in ("og:image",) and a.get("content"):
            self.images.append(urljoin(self.base, a["content"].strip()))
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.parts.append(data)


def html_to_text(html: str, base_url: str) -> dict:
    p = _Extractor(base_url)
    try:
        p.feed(html)
        p.close()
    except Exception:  # malformed markup: keep whatever was parsed
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.parts))
    text = re.sub(r"\n\s*\n+", "\n", text).strip()
    return {"title": p.title.strip()[:300], "text": text, "links": _dedup(p.links), "images": _dedup(p.images)}


def _dedup(items):
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def decode_body(body: bytes, content_type: str | None) -> str:
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    for enc in ([m.group(1)] if m else []) + ["utf-8", "latin-1"]:
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def profile_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    pattern = PROFILE_HOSTS.get(host)
    if not pattern or not re.match(pattern, parts.path or ""):
        return False
    first = (parts.path.strip("/").split("/") or [""])[0].lstrip("@").lower()
    return first not in _NOT_PROFILE


def find_emails(text: str, links: list[str]) -> list[str]:
    found = EMAIL_IN_TEXT.findall(text)
    found += [l[7:].split("?")[0] for l in links if l.lower().startswith("mailto:")]
    return _dedup([e.strip().strip(".") for e in found if "@" in e])


def find_phones(text: str, links: list[str]) -> list[str]:
    found = PHONE_IN_TEXT.findall(text)
    found += [l[4:] for l in links if l.lower().startswith("tel:")]
    out = []
    for f in found:
        digits = re.sub(r"\D", "", f)
        if 8 <= len(digits) <= 15:
            out.append(f.strip())
    return _dedup(out)


def normalize_for_match(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()
