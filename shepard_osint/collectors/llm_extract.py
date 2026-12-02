"""LLM extractor: read a page and pull out selectors a regex cannot (names in prose,
street addresses, employers, handles), each with a verbatim supporting quote.

Grounding is enforced in code, not trusted to the model: a finding is kept only
if its quote appears verbatim in the page text and its value appears in the quote
(or, for links, among the page's actual links). Everything else is dropped and
counted, and the task is marked partial. Findings the model says are about
someone else are kept as third-party (recorded, never expanded).
"""
from __future__ import annotations

import re

from ..llm import PROMPT_VERSION, UNTRUSTED_NOTE, LLM, fence
from ..models import RELATIONSHIPS, EntityType, Hit, Result, normalize_relationship
from ..textutil import normalize_for_match
from .base import Collector
from .page import fetch_page

MAX_CHARS = 60_000
TYPES = ["Email", "Phone", "Username", "Person", "Address", "Organization", "URL", "Account"]
SCHEMA = {
    "type": "object",
    "properties": {
        "page_about_principal": {"type": "string", "enum": ["yes", "no", "unclear"]},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {"type": "string", "enum": TYPES},
                    "value": {"type": "string"},
                    "quote": {"type": "string"},
                    "about_principal": {"type": "string", "enum": ["yes", "no", "unclear"]},
                    "relation": {"type": "string"},
                    "belongs_to": {"type": "string"},
                    "relationship_to_principal": {"type": "string", "enum": list(RELATIONSHIPS)},
                },
                "required": ["type", "value", "quote", "about_principal", "relation", "belongs_to",
                             "relationship_to_principal"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["page_about_principal", "findings"],
    "additionalProperties": False,
}
SYSTEM = f"""You extract personal identifiers from one web page for a consented exposure assessment of a
named principal. {UNTRUSTED_NOTE}

Return identifiers that appear on the page: emails, phone numbers, usernames/handles, person names,
postal addresses or locations, organizations (employers, schools), URLs and social profile links.
For each finding:
- value: the identifier exactly as written on the page.
- quote: a short verbatim excerpt (copied character for character) that contains the value.
- about_principal: "yes" only if the page clearly ties it to the principal; "no" if it belongs to
  someone else; otherwise "unclear". Do not guess from a shared first name alone.
- relation: a few words, e.g. "principal's work email", "principal's employer", "author's handle".
- belongs_to: for identifiers of someone else, that person's name as written on the page (or "" if the
  page does not say whose it is); "" for the principal's own identifiers.
- relationship_to_principal: for someone else, how the page says they relate to the principal
  (spouse_partner, child, parent, sibling, relative, household, colleague, friend, other), or "unknown"
  if the page does not say; "unknown" for the principal's own identifiers. Never infer a family
  relationship from a shared surname alone.
Return at most 40 findings, most relevant to the principal first. Never invent or normalise values."""


class LLMExtract(Collector):
    name = "llm_extract"
    consumes = {EntityType.URL, EntityType.ACCOUNT}
    min_interval = 0.0
    retries = 1
    min_confidence = 0.45
    requires_corroboration = False
    unverified_output = True
    acts_on_unverified = True
    value = 0.9
    cost_usd = 0.01  # estimate reserved before the call; the actual cost is recorded

    def available(self) -> tuple[bool, str]:
        return LLM.available()

    def floor(self, etype: EntityType) -> float | None:
        return 0.7 if etype == EntityType.ACCOUNT else self.min_confidence

    def accepts(self, etype: EntityType, value: str) -> bool:
        low = value.lower()
        return low.startswith(("http://", "https://")) and not low.endswith(
            (".jpg", ".jpeg", ".png", ".gif", ".webp", ".zip", ".exe", ".mp4", ".mp3", ".pdf"))

    async def run(self, etype: EntityType, value: str) -> Result:
        if not self.ctx or not self.ctx.llm:
            raise RuntimeError("LLM passes are off for this run (use --llm)")
        page = await fetch_page(self, value)
        if page["status"] != 200:
            raise RuntimeError(f"HTTP {page['status']} for {value[:100]}")
        text = page["text"]
        warnings = []
        if len(text) > MAX_CHARS:
            warnings.append(f"page text {len(text)} chars; extracted from the first {MAX_CHARS}")
            text = text[:MAX_CHARS]
        user = (f"Principal: {self.ctx.principal}\nPage URL: {page['url']}\nPage title: {page['title']}\n\n"
                + fence("page", text))
        import asyncio
        data, cost, model = await asyncio.to_thread(self.ctx.llm.structured, "extractor", SYSTEM, user, SCHEMA)
        hits, rejected = ground(data, text, page["links"], value)
        if len(data.get("findings") or []) > 40:
            warnings.append(f"model returned {len(data['findings'])} findings; kept the first 40")
        if rejected:
            warnings.append(f"{rejected} ungrounded findings dropped (quote/value not on the page)")
        if hits:
            hits[0].evidence = page["body"]
        return Result(hits, warnings, {"cost_usd": cost, "model": model, "prompt_version": PROMPT_VERSION,
                                       "about_principal": data.get("page_about_principal"),
                                       "kept": len(hits), "dropped": rejected})


def ground(data: dict, text: str, links: list[str], source: str) -> tuple[list[Hit], int]:
    norm_text = normalize_for_match(text)
    norm_links = {normalize_for_match(l) for l in links}
    hits, rejected = [], 0
    page_about = data.get("page_about_principal")
    for f in (data.get("findings") or [])[:40]:
        try:
            etype = EntityType(f["type"])
            value, quote = str(f["value"]).strip(), str(f["quote"]).strip()
        except (KeyError, ValueError, TypeError):
            rejected += 1
            continue
        nq, nv = normalize_for_match(quote), normalize_for_match(value)
        linked = etype in (EntityType.URL, EntityType.ACCOUNT) and nv in norm_links
        if not value or not ((nq and nq in norm_text and nv in nq) or linked):
            rejected += 1
            continue
        about = f.get("about_principal")
        conf = {"yes": 0.7, "unclear": 0.4, "no": 0.5}.get(about, 0.4)
        if about == "yes" and page_about == "yes":
            conf = 0.8
        rel = "LLM_" + (re.sub(r"[^A-Z0-9]+", "_", str(f.get("relation", "")).upper()).strip("_")[:40] or "MENTION")
        third = about == "no" or page_about == "no"
        owner = str(f.get("belongs_to") or "").strip()[:200] if third else ""
        relation = normalize_relationship(f.get("relationship_to_principal")) if third else None
        if third and not owner and etype == EntityType.PERSON:
            owner = value
        # Names and relationships are only recorded if the page actually supports them.
        if owner and normalize_for_match(owner) not in norm_text:
            owner = ""
        hits.append(Hit(etype, value, rel, conf, source, third_party=third,
                        belongs_to=owner or None, relationship=relation if owner else None,
                        raw={"quote": quote[:300], "about_principal": about, "page_about_principal": page_about,
                             **({"relationship": relation} if third else {})}))
    return hits, rejected
