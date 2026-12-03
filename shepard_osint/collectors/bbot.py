"""BBOT (passive subdomain enumeration) for a domain the principal owns.

Run with `-rf passive`, so BBOT only queries third-party data sources and never
touches the principal's own infrastructure. Its JSON event stream maps onto our
types: DNS_NAME -> Domain, EMAIL_ADDRESS -> Email (third party by default: a
company domain lists colleagues), URL -> URL, SOCIAL -> Account.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from ..models import DOMAIN_RE, EntityType, Hit, Result
from .base import Collector, run_tool, safe_text


class Bbot(Collector):
    name = "bbot"
    consumes = {EntityType.DOMAIN}
    min_interval = 0.0
    timeout_s = 1800
    value = 1.0
    max_events = 5000

    def available(self) -> tuple[bool, str]:
        from ..tools import resolve
        return resolve("bbot") is not None, "bbot not installed (Linux/macOS: `pipx install bbot`)"

    def command(self, domain: str, outdir: str) -> list[str]:
        from ..tools import resolve
        return [resolve("bbot") or "bbot", "-t", domain, "-p", "subdomain-enum", "-rf", "passive", "-om", "json",
                "-o", outdir, "-n", "harness", "-y", "--silent"]

    async def run(self, etype: EntityType, value: str) -> Result:
        if not DOMAIN_RE.match(value):
            raise ValueError(f"not a valid domain: {value!r}")
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = await run_tool(self.command(value, tmp), self.timeout_s)
            files = sorted(Path(tmp).rglob("output.json")) or sorted(Path(tmp).rglob("*.json"))
            if not files:
                raise RuntimeError(f"bbot exited {code} with no JSON output: {safe_text(err)}")
            lines = files[0].read_text(encoding="utf-8", errors="replace").splitlines()
        result = parse_events(lines, value)
        if code:
            result.warnings.append(f"bbot exited with code {code}")
        return result


def parse_events(lines: list[str], domain: str, max_events: int = Bbot.max_events) -> Result:
    hits: list[Hit] = []
    seen: set[tuple] = set()
    bad = 0
    for line in lines[:max_events]:
        try:
            ev = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(ev, dict):
            continue
        typ, data = ev.get("type"), ev.get("data")
        hit = None
        if typ == "DNS_NAME" and isinstance(data, str):
            d = data.lower().rstrip(".")
            if d != domain and d.endswith("." + domain):
                hit = Hit(EntityType.DOMAIN, d, "HAS_SUBDOMAIN", 0.9)
        elif typ == "EMAIL_ADDRESS" and isinstance(data, str):
            hit = Hit(EntityType.EMAIL, data, "EMAIL_AT_DOMAIN", 0.5, third_party=True)
        elif typ == "URL" and isinstance(data, str):
            hit = Hit(EntityType.URL, data, "URL_ON_DOMAIN", 0.7)
        elif typ == "SOCIAL" and isinstance(data, dict) and isinstance(data.get("url"), str):
            hit = Hit(EntityType.ACCOUNT, data["url"], "SOCIAL_LINK", 0.5, raw={"platform": data.get("platform")})
        if hit and (hit.etype, hit.value) not in seen:
            seen.add((hit.etype, hit.value))
            hit.raw = {**hit.raw, "module": ev.get("module")}
            hits.append(hit)
    warnings = []
    if len(lines) > max_events:
        warnings.append(f"{len(lines)} events; parsed the first {max_events}")
    if bad:
        warnings.append(f"{bad} unparseable event lines")
    if hits:
        hits[0].evidence = "\n".join(lines[:max_events]).encode()
    return Result(hits, warnings, {"events": len(lines), "kept": len(hits)})
