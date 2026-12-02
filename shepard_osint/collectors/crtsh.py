"""Certificate transparency (crt.sh): subdomains of a domain the principal owns."""
from __future__ import annotations

from urllib.parse import quote

from ..models import DOMAIN_RE, EntityType, Hit, Result
from .base import Collector


class CrtSh(Collector):
    name = "crtsh"
    consumes = {EntityType.DOMAIN}
    allowed_hosts = {"crt.sh"}
    min_interval = 3.0
    max_results = 2000
    # crt.sh returns spurious 404s under load as well as 5xx.
    retry_statuses = Collector.retry_statuses | {404}
    backoff = 5.0

    async def run(self, etype: EntityType, value: str) -> Result:
        if not DOMAIN_RE.match(value):
            raise ValueError(f"not a valid domain: {value!r}")
        url = f"https://crt.sh/?q={quote('%.' + value, safe='')}&output=json"
        resp = await self.http_get(url, timeout=60)
        if resp.status != 200:
            raise RuntimeError(f"crt.sh HTTP {resp.status}")
        rows = resp.json()
        if not isinstance(rows, list):
            raise ValueError(f"unexpected crt.sh payload type {type(rows).__name__}")
        names: set[str] = set()
        for row in rows:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n and n != value and n.endswith("." + value):
                    names.add(n)
        ordered = sorted(names)
        warnings = []
        if len(ordered) > self.max_results:
            warnings.append(f"{len(ordered)} subdomains found; only the first {self.max_results} were kept")
        hits = [
            Hit(EntityType.DOMAIN, n, "HAS_SUBDOMAIN", confidence=0.95, source_url=url,
                evidence=resp.body if i == 0 else None)
            for i, n in enumerate(ordered[: self.max_results])
        ]
        return Result(hits, warnings, {"certificates": len(rows), "subdomains": len(ordered)})
