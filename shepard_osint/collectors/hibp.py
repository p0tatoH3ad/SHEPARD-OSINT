"""Have I Been Pwned: which breaches an email appears in.

Records breach metadata only (name, date, data classes). It never retrieves or
stores credentials. Requires HIBP_API_KEY in the environment. Redirects are not
followed, so the key header can only ever reach haveibeenpwned.com.
"""
from __future__ import annotations

import os
from urllib.parse import quote

from ..models import EMAIL_RE, EntityType, Hit, Result
from .base import Collector


class HIBP(Collector):
    name = "hibp"
    consumes = {EntityType.EMAIL}
    allowed_hosts = {"haveibeenpwned.com"}
    follow_redirects = False
    min_interval = 6.5  # lowest HIBP tier allows ~10 requests/minute

    def available(self) -> tuple[bool, str]:
        return (bool(os.environ.get("HIBP_API_KEY")), "HIBP_API_KEY not set")

    async def run(self, etype: EntityType, value: str) -> Result:
        if not EMAIL_RE.match(value):
            raise ValueError(f"not a valid email: {value!r}")
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(value, safe='')}?truncateResponse=false"
        resp = await self.http_get(url, headers={"hibp-api-key": os.environ["HIBP_API_KEY"]})
        if resp.status == 404:  # HIBP's documented "not found in any breach"
            return Result([], [], {"breaches": 0})
        if resp.status != 200:
            raise RuntimeError(f"HIBP HTTP {resp.status}")
        breaches = resp.json()
        if not isinstance(breaches, list):
            raise ValueError("unexpected HIBP payload")
        hits = []
        for b in breaches:
            name = b.get("Name") if isinstance(b, dict) else None
            if not isinstance(name, str) or not name:
                raise ValueError(f"HIBP breach record without a Name: {str(b)[:100]!r}")
            classes = b.get("DataClasses")
            hits.append(Hit(
                EntityType.BREACH, name, "EXPOSED_IN", confidence=1.0,
                source_url=f"https://haveibeenpwned.com/PwnedWebsites#{quote(name, safe='')}",
                evidence=resp.body if not hits else None,
                raw={
                    "Title": b.get("Title"), "Domain": b.get("Domain"), "BreachDate": b.get("BreachDate"),
                    "PwnCount": b.get("PwnCount"), "IsVerified": b.get("IsVerified"),
                    "DataClasses": [str(c) for c in classes] if isinstance(classes, list) else [],
                },
            ))
        return Result(hits, [], {"breaches": len(hits)})
