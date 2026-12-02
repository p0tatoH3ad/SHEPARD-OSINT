"""Wayback Machine CDX: archived URLs under a domain (old bios, contact pages, PDFs).

`collapse=urlkey` is avoided: it is expensive server-side and regularly returns
502/504. Rows are deduplicated client-side instead (earliest capture kept), and
the engine's URL canonicalisation merges :80/:443 variants. Results are paged
with CDX resume keys up to `max_pages`; if more remain, the task is reported as
partial, not silently accepted.
"""
from __future__ import annotations

from urllib.parse import quote

from ..models import DOMAIN_RE, EntityType, Hit, Result, canonicalize
from .base import Collector


class Wayback(Collector):
    name = "wayback"
    consumes = {EntityType.DOMAIN}
    allowed_hosts = {"web.archive.org"}
    min_interval = 2.0
    backoff = 5.0
    limit = 1000
    timeout_s = 120

    max_pages = 5

    async def run(self, etype: EntityType, value: str) -> Result:
        if not DOMAIN_RE.match(value):
            raise ValueError(f"not a valid domain: {value!r}")
        base = (
            "https://web.archive.org/cdx/search/cdx?url="
            f"{quote(value, safe='')}/*&output=json&fl=original,timestamp&limit={self.limit}&showResumeKey=true"
        )
        captures: list = []
        first_body = None
        resume, pages = None, 0
        while pages < self.max_pages:
            url = base + (f"&resumeKey={quote(resume, safe='')}" if resume else "")
            resp = await self.http_get(url, timeout=self.timeout_s)
            if resp.status != 200:
                raise RuntimeError(f"Wayback CDX HTTP {resp.status}")
            pages += 1
            first_body = first_body or resp.body
            rows = resp.json() if resp.body.strip() else []  # empty body = no captures
            if not isinstance(rows, list):
                raise ValueError(f"unexpected CDX payload type {type(rows).__name__}")
            rows, resume = split_resume(rows)
            captures += rows[1:]  # first row is the header
            if not resume:
                break
        earliest: dict[str, tuple[str, str]] = {}
        for row in captures:
            if not (isinstance(row, list) and len(row) >= 2):
                continue
            original, ts = str(row[0]), str(row[1])
            try:
                key = canonicalize(EntityType.URL, original)
            except ValueError:
                continue
            if key not in earliest or ts < earliest[key][1]:
                earliest[key] = (original, ts)
        warnings = []
        if resume:
            warnings.append(f"archive has more than {pages * self.limit} captures; read {pages} pages "
                            f"(raise Wayback.max_pages for full coverage)")
        hits = [
            Hit(EntityType.URL, key, "ARCHIVED_URL", confidence=0.9,
                source_url=f"https://web.archive.org/web/{ts}/{original}",
                evidence=first_body if i == 0 else None, raw={"first_capture": ts})
            for i, (key, (original, ts)) in enumerate(sorted(earliest.items()))
        ]
        return Result(hits, warnings, {"captures": len(captures), "unique_urls": len(earliest), "pages": pages})


def split_resume(rows: list) -> tuple[list, str | None]:
    """CDX appends an empty row then [resumeKey] when more results exist."""
    if len(rows) >= 2 and rows[-2] == [] and isinstance(rows[-1], list) and len(rows[-1]) == 1:
        return rows[:-2], str(rows[-1][0])
    return rows, None
