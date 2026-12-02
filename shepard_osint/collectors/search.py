"""Web search (Brave Search API): where the principal's selectors appear on the open web.

Queries are exact-phrase searches for a selector, or planner-written queries that
the engine has already checked contain a known selector. Result URLs are leads,
not findings: `page` fetches them and the extractors decide what is relevant.
Set BRAVE_API_KEY. Cost per query is configurable (BRAVE_COST_USD, default $0.005).
"""
from __future__ import annotations

import os
from urllib.parse import urlencode

from ..models import EntityType, Hit, Result
from ..textutil import normalize_for_match
from .base import Collector


class BraveSearch(Collector):
    name = "search"
    consumes = {EntityType.PERSON, EntityType.EMAIL, EntityType.USERNAME, EntityType.PHONE, EntityType.QUERY}
    allowed_hosts = {"api.search.brave.com"}
    follow_redirects = False
    min_interval = 1.1   # free tier: 1 query/second
    requires_corroboration = False  # a phrase search is a read-only lookup; results start low
    unverified_output = True        # result URLs are leads, not facts
    value = 1.2
    count = 20

    def __init__(self):
        super().__init__()
        self.cost_usd = float(os.environ.get("BRAVE_COST_USD", "0.005"))

    def available(self) -> tuple[bool, str]:
        return bool(os.environ.get("BRAVE_API_KEY")), "BRAVE_API_KEY not set"

    @staticmethod
    def query_for(etype: EntityType, value: str) -> str:
        if etype == EntityType.QUERY:
            return value
        return '"' + value.replace('"', "") + '"'

    async def run(self, etype: EntityType, value: str) -> Result:
        q = self.query_for(etype, value)
        url = "https://api.search.brave.com/res/v1/web/search?" + urlencode({"q": q, "count": self.count})
        resp = await self.http_get(url, headers={"Accept": "application/json",
                                                 "X-Subscription-Token": os.environ["BRAVE_API_KEY"]})
        if resp.status != 200:
            raise RuntimeError(f"Brave Search HTTP {resp.status}")
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError(f"unexpected Brave payload type {type(data).__name__}")
        web = data.get("web") or {}
        results = web.get("results") if isinstance(web, dict) else None
        if results is None:
            results = []  # Brave omits "web" when there are no results
        if not isinstance(results, list):
            raise ValueError("unexpected Brave results structure")
        needle = normalize_for_match(value if etype != EntityType.QUERY else "")
        hits, malformed = [], 0
        for i, r in enumerate(results):
            if not isinstance(r, dict) or not isinstance(r.get("url"), str):
                malformed += 1
                continue
            snippet = f"{r.get('title', '')} {r.get('description', '')}"
            exact = bool(needle) and needle in normalize_for_match(snippet)
            hits.append(Hit(EntityType.URL, r["url"], "SEARCH_RESULT", 0.6 if exact else 0.45,
                            source_url=url, evidence=resp.body if not hits else None,
                            raw={"query": q, "rank": i + 1, "title": str(r.get("title", ""))[:200],
                                 "snippet": str(r.get("description", ""))[:400], "exact_in_snippet": exact}))
        warnings = [f"{malformed} malformed search results skipped"] if malformed else []
        return Result(hits, warnings, {"query": q, "results": len(results)})
