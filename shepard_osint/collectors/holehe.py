"""holehe: which sites an email address is registered on (via password-reset / signup probes).

Registrations are leaf findings (account-takeover and phishing surface), not
pivots. Rate-limited sites are counted and reported as partial coverage, never
as "not registered". The email is validated and passed after `--`.
"""
from __future__ import annotations

import re
import shutil

from ..models import EMAIL_RE, EntityType, Hit, Result
from .base import Collector, run_tool, safe_text

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_USED = re.compile(r"^\[\+\]\s+(\S+)")
_UNUSED = re.compile(r"^\[-\]\s+(\S+)")
_LIMITED = re.compile(r"^\[[x!]\]\s+(\S+)")


class Holehe(Collector):
    name = "holehe"
    consumes = {EntityType.EMAIL}
    min_interval = 0.0
    timeout_s = 600
    value = 1.1

    def available(self) -> tuple[bool, str]:
        from ..tools import resolve
        return resolve("holehe") is not None, "holehe not installed: `shepard setup holehe`"

    def command(self, email: str) -> list[str]:
        # No --only-used: it hides the rate-limited/error lines we need to report partial coverage.
        from ..tools import resolve
        return [resolve("holehe") or "holehe", "--no-color", "--no-clear", "--", email]

    async def run(self, etype: EntityType, value: str) -> Result:
        if not EMAIL_RE.match(value) or value.startswith("-"):
            raise ValueError(f"not a valid email: {value!r}")
        code, out, err = await run_tool(self.command(value), self.timeout_s)
        result = parse_output(out.decode(errors="replace"), value)
        if code:
            result.warnings.append(f"holehe exited {code}: {safe_text(err, 200)}")
        return result


def parse_output(text: str, email: str) -> Result:
    used, unused, limited = [], [], []
    for line in _ANSI.sub("", text).splitlines():
        line = line.strip()
        if m := _USED.match(line):
            used.append(m.group(1))
        elif m := _UNUSED.match(line):
            unused.append(m.group(1))
        elif m := _LIMITED.match(line):
            limited.append(m.group(1))
    hits = [Hit(EntityType.ACCOUNT, f"{site} (registered: {email})", "REGISTERED_ON", 0.9,
                raw={"site": site, "method": "holehe"}) for site in sorted(set(used))]
    if hits:
        hits[0].evidence = text.encode()
    warnings = [f"{len(set(limited))} sites rate-limited or errored (not checked)"] if limited else []
    if not (used or unused or limited):
        warnings.append("holehe output had no site results")
    return Result(hits, warnings, {"registered": len(set(used)), "not_registered": len(set(unused)),
                                   "rate_limited": len(set(limited))})
