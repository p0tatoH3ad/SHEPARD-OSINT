"""Fetch a public page, keep a capture, and extract selectors deterministically.

Every page fetched is stored as evidence (content-addressed, with the URL and
retrieval time on the observation), so findings can be shown to a principal
and defended later. Extraction here is regex-based and therefore grounded by
construction; the LLM extractor (`llm_extract`) reads the same capture for
things regexes cannot find (names in prose, addresses, relationships).

Extracted selectors start at low confidence: a page that mentions the principal
also mentions other people. The resolver and the LLM passes decide what is theirs.
"""
from __future__ import annotations

from ..models import EntityType, Hit, Result
from ..resolve import name_tokens
from ..textutil import decode_body, find_emails, find_phones, html_to_text, normalize_for_match, profile_url
from .base import Collector

MAX_PAGE = 5 * 1024 * 1024
TEXT_TYPES = ("text/html", "text/plain", "application/xhtml+xml")


class PageFetch(Collector):
    name = "page"
    consumes = {EntityType.URL, EntityType.ACCOUNT}
    min_interval = 1.0
    retries = 1
    min_confidence = 0.4          # pages are cheap and read-only: fetch plausible leads
    requires_corroboration = False
    unverified_output = True     # anything on a page may be planted or about someone else
    acts_on_unverified = True    # fetching a public page is passive
    value = 0.8
    max_links = 25

    def floor(self, etype: EntityType) -> float | None:
        # Profile pages are fetched only once an account is probably the principal's.
        return 0.7 if etype == EntityType.ACCOUNT else self.min_confidence

    def accepts(self, etype: EntityType, value: str) -> bool:
        low = value.lower()
        return low.startswith(("http://", "https://")) and not low.endswith(
            (".jpg", ".jpeg", ".png", ".gif", ".webp", ".zip", ".exe", ".dmg", ".mp4", ".mp3"))

    async def run(self, etype: EntityType, value: str) -> Result:
        page = await fetch_page(self, value)
        if page["status"] != 200:
            raise RuntimeError(f"HTTP {page['status']} for {value[:100]}")
        text, links = page["text"], page["links"]
        mentions = mentions_principal(text + " " + page["title"], self.ctx.principal if self.ctx else "")
        base_conf = {"full": 0.6, "surname": 0.4}.get(mentions, 0.25)
        raw = {"title": page["title"], "final_url": page["url"], "mentions_principal": mentions}
        hits: list[Hit] = []
        for e in find_emails(text, links)[:50]:
            hits.append(Hit(EntityType.EMAIL, e, "MENTIONED_ON", base_conf, value, raw=raw))
        for ph in find_phones(text, links)[:20]:
            hits.append(Hit(EntityType.PHONE, ph, "MENTIONED_ON", base_conf, value, raw=raw))
        profiles = [l for l in links if profile_url(l)]
        for l in profiles[: self.max_links]:
            hits.append(Hit(EntityType.ACCOUNT, l, "LINKS_TO_PROFILE", base_conf, value, raw=raw))
        warnings = []
        emails, phones = find_emails(text, links), find_phones(text, links)
        if len(emails) > 50 or len(phones) > 20:
            warnings.append(f"page lists {len(emails)} emails and {len(phones)} phones; kept 50 and 20")
        if len(profiles) > self.max_links:
            warnings.append(f"{len(profiles)} profile links; kept {self.max_links}")
        if len(text.strip()) < 200:
            warnings.append("page has almost no text (login wall, captcha or script-rendered page?)")
        # Every fetched page is kept as evidence, whether or not it yielded selectors.
        return Result(hits, warnings, {"bytes": len(page["body"]), "mentions_principal": mentions,
                                       "links": len(links), "title": page["title"][:120]},
                      captures=[page["body"]])


async def fetch_page(collector: Collector, url: str) -> dict:
    """Fetch and parse a page once per run; later callers (LLM extractor) reuse it."""
    cache = collector.ctx.pages if collector.ctx else {}
    if url in cache:
        return cache[url]
    resp = await collector.fetch_public(url, TEXT_TYPES, MAX_PAGE)
    ctype = (resp.headers or {}).get("content-type", "")
    html = decode_body(resp.body, ctype)
    parsed = html_to_text(html, resp.url) if "html" in ctype or not ctype else {
        "title": "", "text": html, "links": [], "images": []}
    page = {"status": resp.status, "url": resp.url, "body": resp.body, "content_type": ctype, **parsed}
    if len(cache) > 200:
        cache.pop(next(iter(cache)))
    cache[url] = page
    return page


def mentions_principal(text: str, principal: str) -> str | None:
    """'full' if every name token appears, 'surname' if only the last does, else None."""
    tokens = name_tokens(principal)
    if not tokens:
        return None
    hay = set(name_tokens(normalize_for_match(text)))
    if all(t in hay for t in tokens):
        return "full"
    return "surname" if tokens[-1] in hay else None
