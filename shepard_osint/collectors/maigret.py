"""Maigret: username -> accounts across thousands of sites.

Runs the `maigret` CLI and reads its simple JSON report. Maigret's own recursion
is disabled (--no-recursion): usernames it extracts are returned as hits instead,
so the engine's depth, confidence and third-party rules decide what gets pivoted.

Profile fields Maigret parses from an account page (full name, location, links,
avatar) are attached as child hits of that account, so the chain reads
Username -> Account -> Person rather than linking them straight to the username.

Hardening: usernames are validated and passed after `--` so they can never be
parsed as flags; the subprocess gets an environment without API keys; it is
always reaped on timeout or cancellation. Site errors are counted and a run
where many sites errored is reported as partial, not as "not found".
"""
from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path

from ..config import unreliable_sites
from ..models import USERNAME_RE, EntityType, Hit, Result
from .base import Collector, kill_tree, safe_text, spawn_kwargs, tool_env

# status.ids keys -> (entity type, relationship, confidence relative to the account)
PROFILE_FIELDS = {
    "fullname": (EntityType.PERSON, "PROFILE_NAME", 0.8),
    "name": (EntityType.PERSON, "PROFILE_NAME", 0.8),
    "location": (EntityType.ADDRESS, "PROFILE_LOCATION", 0.6),
    "blog_url": (EntityType.URL, "PROFILE_LINK", 0.8),
    "website": (EntityType.URL, "PROFILE_LINK", 0.8),
    "image": (EntityType.IMAGE, "PROFILE_IMAGE", 0.9),
}
ERROR_RATIO_WARN = 0.2


class Maigret(Collector):
    name = "maigret"
    consumes = {EntityType.USERNAME}
    min_interval = 0.0
    timeout_s = 900
    top_sites = 500      # maigret default; raise for wider (slower) coverage
    request_timeout = 20

    def available(self) -> tuple[bool, str]:
        from ..tools import resolve
        return (resolve("maigret") is not None, "maigret not installed: `shepard setup maigret`")

    def command(self, username: str, outdir: str) -> list[str]:
        return [
            _tool("maigret"), "--json", "simple", "--folderoutput", outdir,
            "--no-recursion", "--no-progressbar", "--no-color",
            "--top-sites", str(self.top_sites), "--timeout", str(self.request_timeout),
            "--", username,
        ]

    async def fetch_report(self, username: str) -> tuple[dict, int, str]:
        """Run maigret; return (report, exit code, stderr tail)."""
        if not USERNAME_RE.match(username):
            raise ValueError(f"username {username!r} has characters maigret checks are not run on")
        with tempfile.TemporaryDirectory() as tmp:
            proc = await asyncio.create_subprocess_exec(
                *self.command(username, tmp),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
                env=tool_env(),
                **spawn_kwargs(),
            )
            try:
                _, err = await asyncio.wait_for(proc.communicate(), self.timeout_s)
            except TimeoutError:
                raise RuntimeError(f"maigret timed out after {self.timeout_s}s")
            finally:
                if proc.returncode is None:  # timeout or cancellation: never orphan the process tree
                    await kill_tree(proc)
            reports = sorted(Path(tmp).glob("*.json"))
            tail = safe_text(err)
            if not reports:
                raise RuntimeError(f"maigret exited {proc.returncode} with no report: {tail}")
            body = reports[0].read_bytes()
        try:
            data = json.loads(body)
        except ValueError as e:
            raise ValueError(f"maigret report is not valid JSON: {e}") from e
        if not isinstance(data, dict):
            raise ValueError("maigret report has unexpected structure")
        return data, proc.returncode, tail

    async def run(self, etype: EntityType, value: str) -> Result:
        data, code, tail = await self.fetch_report(value)
        result = parse_report(data, value, unreliable_sites())
        if code:
            result.warnings.append(f"maigret exited with code {code}: {tail}")
        return result


def parse_report(data: dict, username: str, unreliable: set[str] | None = None) -> Result:
    """`unreliable`: sites that `health` caught claiming random usernames (false positives)."""
    unreliable = unreliable or set()
    hits: list[Hit] = []
    counts = {"checked": 0, "claimed": 0, "available": 0, "error": 0}
    claimed_subset = {}
    for site, info in data.items():
        if not isinstance(info, dict):
            continue
        counts["checked"] += 1
        status = info.get("status") or {}
        state = status.get("status") if isinstance(status, dict) else None
        if state == "Available":
            counts["available"] += 1
            continue
        if state != "Claimed":
            counts["error"] += 1  # Unknown / Illegal / blocked: NOT the same as "not found"
            continue
        url = info.get("url_user") or status.get("url")
        if not isinstance(url, str) or not url:
            counts["error"] += 1
            continue
        counts["claimed"] += 1
        claimed_subset[site] = info
        # Fuzzy/similar-name matches are much less likely to be the same person.
        conf = 0.3 if info.get("is_similar") else 0.6
        children: list[Hit] = []
        ids = status.get("ids") if isinstance(status.get("ids"), dict) else {}
        for key, val in ids.items():
            if key in PROFILE_FIELDS and isinstance(val, str) and val.strip():
                et, rel, c = PROFILE_FIELDS[key]
                children.append(Hit(et, val, rel, c, source_url=url))
        for uname in (info.get("ids_usernames") or {}):
            if isinstance(uname, str) and uname.lower().lstrip("@") != username.lower():
                children.append(Hit(EntityType.USERNAME, uname, "PROFILE_USERNAME", 0.6, source_url=url))
        for link in info.get("ids_links") or []:
            if isinstance(link, str):
                children.append(Hit(EntityType.URL, link, "PROFILE_LINK", 0.7, source_url=url))
        hits.append(Hit(
            EntityType.ACCOUNT, url, "HAS_ACCOUNT", confidence=conf, source_url=url,
            raw={"site": site, "tags": status.get("tags"), "is_similar": info.get("is_similar"), "profile": ids,
                 "site_unreliable": site in unreliable},
            children=children,
        ))
    # Evidence: only the claimed entries, not every probe Maigret made.
    if hits:
        hits[0].evidence = json.dumps(claimed_subset, sort_keys=True, default=str).encode()
    warnings = []
    if counts["checked"] and counts["error"] / counts["checked"] > ERROR_RATIO_WARN:
        warnings.append(f"{counts['error']} of {counts['checked']} sites errored or were inconclusive")
    counts["unreliable_claimed"] = sum(1 for h in hits if h.raw.get("site_unreliable"))
    return Result(hits, warnings, counts)


def claimed_sites(data: dict) -> set[str]:
    """Sites reporting the username as Claimed (used by `health` on random usernames)."""
    return {site for site, info in data.items() if isinstance(info, dict)
            and isinstance(info.get("status"), dict) and info["status"].get("status") == "Claimed"}


def _tool(name: str) -> str:
    from ..tools import resolve
    return resolve(name) or name
