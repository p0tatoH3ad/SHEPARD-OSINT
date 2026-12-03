"""Client-facing exposure report: a presentable HTML/PDF of the confident findings.

The Markdown report (report.py) is the analyst's working document: every score, chain and coverage
gap. This is what goes to the principal: an executive summary, the risks with actions, and one card
per confident finding (where it was found, a link, and a screenshot of the page), grouped by the
same source categories and colours as the live UI.

Rendering uses an installed Chromium browser (Edge or Chrome) in headless mode, so the core stays
dependency-free:
  * screenshots: one isolated, throwaway browser profile per capture (no cookies or logins), http(s)
    URLs whose host resolves to public addresses only, a hard timeout, at most `max_shots` pages;
  * PDF: the report HTML is self-contained (inline CSS, images as data: URIs) and carries a CSP that
    forbids scripts and network access, so printing it cannot fetch or run anything.
Everything scraped is HTML-escaped; links are http(s) only.
"""
from __future__ import annotations

import base64
import html
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .db import Store
from .risk import assess_risks
from .sources import CATEGORIES, entity_category, host_of

log = logging.getLogger(__name__)

_CTRL = re.compile("[\x00-\x1f\x7f-\x9f​-‏  ‪-‮⁦-⁩﻿]+")
CATEGORY_ORDER = ["breach", "broker", "social", "news", "registration", "phone", "photo", "web",
                  "investigator", "archive", "search", "infrastructure", "derived"]
TYPE_LABEL = {"Account": "Online account", "URL": "Web page", "Email": "Email address", "Phone": "Phone number",
              "Address": "Address / location", "Person": "Name", "Organization": "Employer / organisation",
              "Username": "Username", "Domain": "Domain", "Breach": "Data breach", "Image": "Image"}
SKIP_TYPES = {"Query", "Image"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
RELATIONSHIP_LABEL = {"spouse_partner": "spouse / partner", "child": "child", "parent": "parent",
                      "sibling": "sibling", "relative": "relative", "household": "household member",
                      "colleague": "colleague", "friend": "friend", "other": "other", "unknown": "not stated"}
SOURCE_LABEL = {"hibp": "Have I Been Pwned", "pdl": "People Data Labs", "holehe": "Account registration check",
                "maigret": "Username search", "twilio": "Phone lookup", "search": "Web search", "page": "Web page",
                "llm_extract": "Web page (AI-read)", "agent": "Investigator", "crtsh": "Certificate logs",
                "wayback": "Web archive", "bbot": "Domain recon", "image": "Image match", "exif": "Photo metadata",
                "derive": "Derived", "planner": "Web search"}
_REGISTERED = re.compile(r"^(\S+) \(registered: (.+)\)$")
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"')]+")


# ---- data ---------------------------------------------------------------------------------------
@dataclass
class Finding:
    id: str
    etype: str
    title: str
    value: str
    category: str
    confidence: float
    level: str                      # Confirmed / High / Likely
    link: str | None = None         # the thing itself (account, page) or where it was found
    found_on: str | None = None     # page it was found on, when different from link
    shot_url: str | None = None     # page to screenshot
    sources: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    contested: bool = False
    first_seen: str = ""


def _clean(s, limit: int = 300) -> str:
    s = _CTRL.sub(" ", str(s or "")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _http(url: str | None) -> str | None:
    if not url:
        return None
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return None
    return url.strip() if p.scheme in ("http", "https") and p.hostname else None


def _threshold(store: Store) -> float:
    run = store.last_run()
    try:
        return float(json.loads(run["config"]).get("threshold", 0.7)) if run else 0.7
    except (ValueError, TypeError):
        return 0.7


def collect(store: Store) -> dict:
    """Everything the report shows, as plain data (also used by tests)."""
    eng = store.engagement()
    if eng is None:
        raise RuntimeError("No engagement in this database.")
    t = _threshold(store)
    labels = store.labels()
    findings: list[Finding] = []
    seeds: list[tuple[str, str]] = []
    excluded = 0
    for e in store.entities():
        verdict = labels.get(e["id"])
        if e["etype"] in SKIP_TYPES:
            continue
        if e["is_subject"]:
            seeds.append((TYPE_LABEL.get(e["etype"], e["etype"]), _clean(e["value"], 120)))
            continue
        if verdict in ("rejected", "namesake") or e["is_third_party"]:
            excluded += 1
            continue
        if not (verdict == "confirmed" or e["confidence"] >= t):
            continue
        obs = store.observations(e["id"])
        if e["etype"] == "Organization" and obs and {o["collector"] for o in obs} == {"twilio"}:
            continue  # a phone's carrier: shown on the phone number instead
        cat, _ = entity_category(e, obs)
        raw = {}
        for o in obs:
            try:
                raw = json.loads(o["raw_json"] or "{}") or raw
            except ValueError:
                pass
            if raw:
                break
        source = next((_http(o["source_url"]) for o in obs if _http(o["source_url"])), None)
        value = _clean(e["value"], 400)
        own_link = _http(e["value"]) if e["etype"] in ("Account", "URL") else None
        title = value
        if e["etype"] == "Account" and own_link:
            title = f"{host_of(own_link)}  ·  {_clean(urlsplit(own_link).path.strip('/'), 80) or '/'}"
        elif e["etype"] == "Account":
            m = _REGISTERED.match(value)  # holehe: "spotify.com (registered: x@y)"
            title = m.group(1) if m else value
        elif e["etype"] == "URL":
            title = _clean(raw.get("title"), 120) or host_of(own_link) or value
        skeptic = store.latest_assessment(e["id"], "skeptic")
        details = []
        if e["etype"] == "Breach":
            classes = raw.get("DataClasses") if isinstance(raw.get("DataClasses"), list) else []
            if raw.get("BreachDate"):
                details.append(f"Breach date: {_clean(raw['BreachDate'], 20)}")
            if classes:
                details.append("Data exposed: " + _clean(", ".join(map(str, classes)), 300))
        if e["etype"] == "Account" and not own_link:
            m = _REGISTERED.match(value)
            if m:
                details.append(f"Registered with {_clean(m.group(2), 120)}")
        if e["etype"] == "Phone":
            details += _carrier(store, e["id"])
        from . import faces
        fm = faces.similarity_for(store, e)
        if fm is not None and fm[0] >= faces.MATCH:
            details.append(f"Face {'matches' if faces.feature(fm) == 1.0 else 'probably matches'} the principal's "
                           f"reference photo (face score {fm[0]:.2f}; match at {faces.STRONG:.2f})")
        snippet = _clean(raw.get("snippet") or raw.get("quote"), 260)
        if snippet:
            details.append(f"“{snippet}”")
        level = "Confirmed" if verdict == "confirmed" else "High" if e["confidence"] >= 0.9 else "Likely"
        findings.append(Finding(
            id=e["id"], etype=e["etype"], title=title, value=value, category=cat, confidence=e["confidence"],
            level=level, link=own_link or source, found_on=source if own_link and source != own_link else None,
            shot_url=own_link or (source if e["etype"] != "Breach" else None),
            sources=sorted({SOURCE_LABEL.get(o["collector"], o["collector"]) for o in obs}), details=details,
            contested=bool(skeptic and skeptic.get("verdict") == "doubtful"),
            first_seen=(obs[0]["retrieved_at"][:10] if obs else "")))
    findings.sort(key=lambda f: (CATEGORY_ORDER.index(f.category) if f.category in CATEGORY_ORDER else 99,
                                 -f.confidence, f.title))
    risks = sorted(assess_risks(store, t), key=lambda r: SEVERITY_ORDER.get(r.severity, 9))
    assoc = []
    for a in store.associates():
        assoc.append((_clean(a["name"], 80), RELATIONSHIP_LABEL.get(a["relationship"], a["relationship"]),
                      len(store.associate_entities(a["id"]))))
    run = store.last_run()
    skipped = json.loads(run["collectors_skipped"]) if run and run["collectors_skipped"] else {}
    loaded = json.loads(run["collectors_loaded"]) if run and run["collectors_loaded"] else []
    pending = sum(1 for e in store.entities() if not e["is_subject"] and e["id"] not in labels
                  and not e["is_third_party"] and 0.3 <= e["confidence"] < t and e["etype"] not in SKIP_TYPES)
    return {"engagement": eng, "threshold": t, "findings": findings, "seeds": seeds, "risks": risks,
            "associates": assoc, "excluded": excluded, "pending": pending, "spend": store.spend(),
            "collectors": loaded, "unavailable": skipped, "tasks": store.task_counts()}


def _carrier(store: Store, phone_id: str) -> list[str]:
    """Carrier and line type from a phone lookup, as detail lines for the phone number."""
    out = []
    rows = store.conn.execute(
        "SELECT e.value FROM observation o JOIN entity e ON e.id=o.output_entity "
        "WHERE o.input_entity=? AND o.collector='twilio' AND e.etype='Organization'", (phone_id,)).fetchall()
    line = None
    for t in store.conn.execute("SELECT note FROM task WHERE entity_id=? AND collector='twilio'", (phone_id,)):
        try:
            line = (json.loads(t["note"] or "{}").get("stats") or {}).get("line_type") or line
        except ValueError:
            pass
    parts = [_clean(r["value"], 80) for r in rows]
    if parts or line:
        out.append("Carrier: " + ", ".join(parts or ["unknown"]) + (f" · {_clean(line, 30)} line" if line else ""))
    return out


# ---- screenshots ---------------------------------------------------------------------------------
def find_browser() -> str | None:
    """A Chromium browser for headless rendering: SHEPARD_OSINT_BROWSER, then Edge, then Chrome."""
    env = os.environ.get("SHEPARD_OSINT_BROWSER")
    if env and Path(env).is_file():
        return env
    candidates = []
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            if base:
                candidates += [Path(base) / "Microsoft/Edge/Application/msedge.exe",
                               Path(base) / "Google/Chrome/Application/chrome.exe"]
    for c in candidates:
        if c.is_file():
            return str(c)
    for name in ("msedge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _public_url(url: str) -> bool:
    """http(s) on the default port, and every address the host resolves to is public."""
    import socket
    from .collectors.base import _is_public
    try:
        p = urlsplit(url)
        if p.scheme not in ("http", "https") or not p.hostname or p.port not in (None, 80, 443):
            return False
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
        return bool(infos) and all(_is_public(ipaddress.ip_address(i[4][0].split("%")[0])) for i in infos)
    except (ValueError, OSError):
        return False


_BASE_FLAGS = ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--disable-extensions", "--disable-sync", "--disable-background-networking",
               "--disable-component-update", "--mute-audio", "--hide-scrollbars", "--disable-notifications",
               "--deny-permission-prompts"]


def _run_browser(browser: str, args: list[str], timeout: float) -> bool:
    profile = tempfile.mkdtemp(prefix="shepard-browser-")
    try:
        proc = subprocess.Popen([browser, *_BASE_FLAGS, f"--user-data-dir={profile}", *args],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=_browser_env(),
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            proc.wait(timeout=timeout)
            return proc.returncode == 0
        except subprocess.TimeoutExpired:
            _kill(proc)
            return False
    finally:
        shutil.rmtree(profile, ignore_errors=True)


def _browser_env() -> dict:
    from .collectors.base import tool_env
    return tool_env()


def _kill(proc) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def screenshot(browser: str, url: str, out: Path, timeout: float = 35.0) -> bool:
    if not _public_url(url):
        return False
    ok = _run_browser(browser, ["--window-size=1280,900", "--force-device-scale-factor=0.5",
                                "--virtual-time-budget=7000", f"--screenshot={out}", url], timeout)
    return ok and out.is_file() and out.stat().st_size > 1000


def capture_all(findings: list[Finding], browser: str, max_shots: int = 40, workers: int = 3) -> dict[str, str]:
    """Screenshot each distinct page (up to max_shots). Returns {url: data URI}."""
    urls = list(dict.fromkeys(f.shot_url for f in findings if f.shot_url))[:max_shots]
    if not urls:
        return {}
    tmp = Path(tempfile.mkdtemp(prefix="shepard-shots-"))
    out: dict[str, str] = {}
    try:
        def one(i_url):
            i, url = i_url
            path = tmp / f"{i}.jpg"
            try:
                if screenshot(browser, url, path):
                    return url, "data:image/jpeg;base64," + base64.b64encode(path.read_bytes()).decode()
            except Exception as e:  # a screenshot is a nicety: never fail the report over one
                log.warning("screenshot of %s failed: %s", url, e)
            return url, None
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for url, data in pool.map(one, enumerate(urls)):
                if data:
                    out[url] = data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


# ---- HTML -----------------------------------------------------------------------------------------
def _e(s) -> str:
    return html.escape(_clean(s, 2000), quote=True)


def _a(url: str | None, text: str | None = None) -> str:
    u = _http(url)
    if not u:
        return _e(text or url or "")
    return f'<a href="{html.escape(u, quote=True)}" rel="noreferrer">{_e(text or u)}</a>'


def _linkify(text: str) -> str:
    """Escape text and turn http(s) URLs in it into links."""
    out, pos = [], 0
    s = _clean(text, 2000)
    for m in _URL_IN_TEXT.finditer(s):
        out.append(html.escape(s[pos:m.start()]))
        out.append(_a(m.group(0)))
        pos = m.end()
    out.append(html.escape(s[pos:]))
    return "".join(out)


def _exposure(risks) -> tuple[str, str]:
    sev = {r.severity for r in risks}
    if "high" in sev:
        return "High", "high"
    if "medium" in sev:
        return "Elevated", "medium"
    return ("Moderate", "low") if risks else ("Low", "info")


CSS = """
@page { size: Letter; margin: 16mm 15mm 18mm;
  @bottom-left { content: "CONFIDENTIAL · Digital exposure assessment"; font: 8pt 'Segoe UI', Arial, sans-serif; color: #6b7280; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt 'Segoe UI', Arial, sans-serif; color: #6b7280; } }
@page :first { @bottom-left { content: none; } @bottom-right { content: none; } }
* { box-sizing: border-box; }
body { font: 10pt/1.45 'Segoe UI', Arial, sans-serif; color: #111827; margin: 0; }
h1 { font-size: 26pt; margin: 0 0 6pt; letter-spacing: -.01em; }
h2 { font-size: 15pt; margin: 0 0 10pt; padding-bottom: 5pt; border-bottom: 2px solid #111827; }
h3 { font-size: 11.5pt; margin: 16pt 0 8pt; display: flex; align-items: center; gap: 8px; }
a { color: #1d4ed8; text-decoration: none; overflow-wrap: anywhere; }
.page { break-after: page; } .newpage { break-before: page; }
.muted { color: #6b7280; } .small { font-size: 8.5pt; }
.cover { height: 245mm; display: flex; flex-direction: column; justify-content: space-between; }
.brand { font-size: 9pt; letter-spacing: .18em; text-transform: uppercase; color: #6b7280; font-weight: 600; }
.cover .title { margin-top: 70mm; }
.cover .subject { font-size: 15pt; color: #374151; }
.cover .meta { display: grid; grid-template-columns: 38mm 1fr; gap: 4pt 10pt; font-size: 9.5pt; }
.cover .meta dt { color: #6b7280; } .cover .meta dd { margin: 0; }
.notice { border: 1px solid #e5e7eb; background: #f9fafb; padding: 8pt 10pt; border-radius: 6pt; font-size: 8.5pt; color: #374151; }
.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8pt; margin: 10pt 0 14pt; }
.kpi { border: 1px solid #e5e7eb; border-radius: 6pt; padding: 8pt 10pt; }
.kpi b { display: block; font-size: 18pt; line-height: 1.1; } .kpi span { font-size: 8.5pt; color: #6b7280; }
.rating { display: inline-block; padding: 3pt 10pt; border-radius: 99pt; color: #fff; font-weight: 700; font-size: 10pt; }
.sev { display: inline-block; padding: 1pt 6pt; border-radius: 3pt; color: #fff; font-weight: 700; font-size: 7.5pt;
  text-transform: uppercase; letter-spacing: .04em; vertical-align: 1px; }
.high { background: #dc2626; } .medium { background: #d97706; } .low { background: #64748b; } .info { background: #0284c7; }
.toprisks { margin: 0; padding-left: 16pt; } .toprisks li { margin: 3pt 0; }
.risk { border: 1px solid #e5e7eb; border-left: 4px solid #9ca3af; border-radius: 4pt; padding: 9pt 11pt; margin: 0 0 9pt; break-inside: avoid; }
.risk.r-high { border-left-color: #dc2626; } .risk.r-medium { border-left-color: #d97706; }
.risk h4 { margin: 0 0 4pt; font-size: 10.5pt; } .risk p { margin: 0 0 5pt; }
.risk ul { margin: 2pt 0 0; padding-left: 15pt; } .risk .rel { font-size: 8.5pt; color: #6b7280; margin-top: 5pt; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; flex: none; }
.count { font-weight: 400; color: #6b7280; font-size: 9.5pt; }
.card { display: grid; grid-template-columns: 1fr 62mm; gap: 10pt; border: 1px solid #e5e7eb; border-radius: 6pt;
  padding: 9pt 10pt; margin: 0 0 8pt; break-inside: avoid; }
.keep { break-inside: avoid; }
.card .type { font-size: 7.5pt; text-transform: uppercase; letter-spacing: .06em; color: #6b7280; font-weight: 600; }
.card .ttl { font-size: 10.5pt; font-weight: 600; margin: 1pt 0 3pt; overflow-wrap: anywhere; }
.card .val { font: 8.5pt Consolas, 'Cascadia Code', monospace; color: #374151; overflow-wrap: anywhere; margin-bottom: 3pt; }
.card .det { font-size: 8.5pt; color: #374151; margin: 2pt 0; }
.card .foot { font-size: 8pt; color: #6b7280; margin-top: 4pt; }
.badge { display: inline-block; font-size: 7.5pt; font-weight: 700; padding: 1pt 6pt; border-radius: 99pt; border: 1px solid; margin-right: 4pt; }
.b-confirmed { color: #15803d; border-color: #86efac; background: #f0fdf4; }
.b-high { color: #1d4ed8; border-color: #93c5fd; background: #eff6ff; }
.b-likely { color: #92400e; border-color: #fcd34d; background: #fffbeb; }
.b-contested { color: #b91c1c; border-color: #fca5a5; background: #fef2f2; }
table.find { margin: 0 0 8pt; } table.find td { padding: 6pt; } table.find tr { break-inside: avoid; }
table.find td:nth-child(2) { width: 22mm; } table.find td.where { width: 52mm; font-size: 8.5pt; overflow-wrap: anywhere; }
table.find .ttl { font-weight: 600; } table.find .type { font-size: 7pt; text-transform: uppercase; letter-spacing: .06em; color: #6b7280; }
table.find .val { font: 8pt Consolas, monospace; color: #374151; } table.find .det { font-size: 8.5pt; color: #374151; }
table.find .foot { font-size: 7.5pt; color: #9ca3af; margin-top: 2pt; }
.cap { font-size: 7pt; color: #9ca3af; text-align: right; margin-top: 2pt; }
.shot { width: 62mm; height: 44mm; object-fit: cover; object-position: top; border: 1px solid #d1d5db; border-radius: 4pt; }
table { width: 100%; border-collapse: collapse; font-size: 9pt; }
th, td { text-align: left; padding: 4pt 6pt; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
th { font-size: 8pt; text-transform: uppercase; letter-spacing: .05em; color: #6b7280; }
.cols { columns: 2; column-gap: 14pt; } .cols li { break-inside: avoid; }
.legend { display: flex; flex-wrap: wrap; gap: 4pt 12pt; font-size: 8.5pt; margin: 4pt 0 10pt; }
.legend span { display: inline-flex; align-items: center; gap: 4pt; }
"""


def build_html(data: dict, shots: dict[str, str] | None = None, generated: datetime | None = None) -> str:
    shots = shots or {}
    eng = data["engagement"]
    gen = (generated or datetime.now(timezone.utc)).astimezone()
    findings: list[Finding] = data["findings"]
    risks = data["risks"]
    rating, rclass = _exposure(risks)
    cats_present = [c for c in CATEGORY_ORDER if any(f.category == c for f in findings)]
    by_cat = {c: [f for f in findings if f.category == c] for c in cats_present}
    n_accounts = sum(1 for f in findings if f.etype == "Account")
    n_brokers = len(by_cat.get("broker", []))
    n_breach = sum(1 for f in findings if f.etype == "Breach")
    o: list[str] = []
    w = o.append

    # cover
    w('<section class="page cover"><div>')
    w('<div class="brand">SHEPARD-OSINT</div>')
    w('<div class="title"><h1>Digital Exposure Assessment</h1>')
    w(f'<div class="subject">{_e(eng["principal_name"])}</div></div></div>')
    w('<div><dl class="meta">')
    w(f'<dt>Report date</dt><dd>{gen:%B %d, %Y}</dd>')
    w(f'<dt>Engagement</dt><dd>{_e(eng["id"][:8])}</dd>')
    w(f'<dt>Overall exposure</dt><dd><span class="rating {rclass}">{rating}</span></dd>')
    w(f'<dt>Consent on file</dt><dd>SHA-256 {_e(eng["consent_sha256"][:16])}…</dd>')
    w('</dl><p class="notice">This report contains personal information about the principal, gathered from '
      'public and commercial sources with the principal\'s written consent. Handle it as confidential. '
      'Findings are listed only when the assessment is confident they belong to the principal; namesakes '
      'and other people are excluded.</p></div></section>')

    # summary
    w('<section class="page"><h2>Summary</h2>')
    w(f'<p>Overall exposure: <span class="rating {rclass}">{rating}</span></p>')
    w('<div class="kpis">')
    for n, label in ((len(findings), "confident findings"), (len(risks), "risks identified"),
                     (n_accounts, "online accounts"), (n_brokers, "data-broker records")):
        w(f'<div class="kpi"><b>{n}</b><span>{label}</span></div>')
    w('</div><div class="kpis">')
    for n, label in ((n_breach, "data breaches"), (len(data["associates"]), "relatives / associates noted"),
                     (data["excluded"], "namesakes & others excluded"), (data["pending"], "leads awaiting review")):
        w(f'<div class="kpi"><b>{n}</b><span>{label}</span></div>')
    w('</div>')
    if risks:
        w('<h3>Most important</h3><ol class="toprisks">')
        for r in risks[:6]:
            w(f'<li><span class="sev {r.severity}">{_e(r.severity)}</span> {_e(r.title)}</li>')
        w('</ol>')
    else:
        w('<p class="muted">No risks were identified among the confident findings.</p>')
    if cats_present:
        w('<h3>Where your information was found</h3><table><tr><th>Source</th><th>Findings</th></tr>')
        for c in cats_present:
            label, colour = CATEGORIES.get(c, (c, "#9ca3af"))
            w(f'<tr><td><span class="dot" style="background:{colour}"></span> {_e(label)}</td>'
              f'<td>{len(by_cat[c])}</td></tr>')
        w('</table>')
    if data["seeds"]:
        w('<h3>Starting information provided</h3><ul class="cols small">')
        for t, v in data["seeds"]:
            w(f'<li>{_e(t)}: {_e(v)}</li>')
        w('</ul>')
    w('</section>')

    # risks
    if risks:
        w('<section class="page"><h2>Risks and recommended actions</h2>')
        names = {f.id: f for f in findings}
        for r in risks:
            w(f'<div class="risk r-{r.severity}"><h4><span class="sev {r.severity}">{_e(r.severity)}</span> '
              f'{_e(r.title)}</h4><p>{_e(r.detail)}</p>')
            if r.remediation:
                w('<ul>' + "".join(f'<li>{_linkify(s)}</li>' for s in r.remediation) + '</ul>')
            rel = [names[x] for x in r.entities if x in names][:6]
            if rel:
                w('<div class="rel">Related findings: ' + "; ".join(_e(f.title) for f in rel)
                  + (f" and {len(r.entities) - len(rel)} more" if len(r.entities) > len(rel) else "") + '</div>')
            w('</div>')
        w('</section>')

    # findings
    w('<section><h2>Findings</h2>')
    if not findings:
        w('<p class="muted">No findings have reached the confidence needed to attribute them to the principal. '
          'Leads awaiting analyst review are not shown.</p>')
    w('<div class="legend">')
    for lvl, cls, desc in (("Confirmed", "confirmed", "verified by the analyst"),
                           ("High", "high", "strong, independent evidence"),
                           ("Likely", "likely", "probable; not yet verified")):
        w(f'<span><span class="badge b-{cls}">{lvl}</span>{desc}</span>')
    w('</div>')
    def row(f: Finding) -> str:
        h = [f'<tr><td><div class="type">{_e(TYPE_LABEL.get(f.etype, f.etype))}</div><div class="ttl">{_e(f.title)}</div>']
        if f.value != f.title and f.etype not in ("Account", "URL"):
            h.append(f'<div class="val">{_e(f.value)}</div>')
        h += [f'<div class="det">{_e(d)}</div>' for d in f.details]
        h.append(f'</td><td><span class="badge b-{f.level.lower()}">{f.level}</span>')
        if f.contested:
            h.append('<br><span class="badge b-contested">Contested</span>')
        where = _a(f.link, host_of(f.link) or f.link) if f.link else _e(", ".join(f.sources))
        via = f'{_e(", ".join(f.sources))} · ' if f.link else ""
        h.append(f'</td><td class="where">{where}<div class="foot">{via}ref {_e(f.id[:8])}</div></td></tr>')
        return "".join(h)

    def card(f: Finding, img: str) -> str:
        h = [f'<div class="card"><div><div class="type">{_e(TYPE_LABEL.get(f.etype, f.etype))}</div>',
             f'<div class="ttl">{_e(f.title)}</div>']
        if f.value != f.title and not (f.etype in ("Account", "URL") and f.link == f.value):
            h.append(f'<div class="val">{_e(f.value)}</div>')
        h.append(f'<span class="badge b-{f.level.lower()}">{f.level}</span>')
        if f.contested:
            h.append('<span class="badge b-contested">Contested</span>')
        h += [f'<div class="det">{_e(d)}</div>' for d in f.details]
        if f.link:
            h.append(f'<div class="det">{"Link" if f.etype in ("Account", "URL") else "Found on"}: {_a(f.link)}</div>')
        if f.found_on:
            h.append(f'<div class="det">Found via: {_a(f.found_on)}</div>')
        h.append(f'<div class="foot">Source: {_e(", ".join(f.sources) or "n/a")}'
                 f'{" · first seen " + _e(f.first_seen) if f.first_seen else ""} · ref {_e(f.id[:8])}</div></div>')
        h.append(f'<div><img class="shot" src="{img}" alt=""><div class="cap">Captured {gen:%b %d, %Y}</div></div></div>')
        return "".join(h)

    for c in cats_present:
        label, colour = CATEGORIES.get(c, (c, "#9ca3af"))
        head = (f'<h3><span class="dot" style="background:{colour}"></span>{_e(label)} '
                f'<span class="count">({len(by_cat[c])})</span></h3>')
        rows = [f for f in by_cat[c] if not shots.get(f.shot_url or "")]
        blocks = []
        if rows:
            blocks.append('<table class="find"><tr><th>Finding</th><th>Confidence</th><th>Where</th></tr>'
                          + "".join(row(f) for f in rows) + '</table>')
        blocks += [card(f, shots[f.shot_url]) for f in by_cat[c] if shots.get(f.shot_url or "")]
        # The heading travels with its first block so it is never stranded at the foot of a page.
        w(f'<div class="keep">{head}{blocks[0]}</div>')
        for b in blocks[1:]:
            w(b)
    w('</section>')

    # associates + method
    w('<section class="newpage">')
    if data["associates"]:
        w('<h2>Relatives and associates</h2><p class="small muted">People linked to the principal in the sources. '
          'They were recorded only; nothing further was collected about them.</p>')
        w('<table><tr><th>Name</th><th>Relationship</th><th>Items on file</th></tr>')
        for name, rel, n in data["associates"]:
            w(f'<tr><td>{_e(name)}</td><td>{_e(rel)}</td><td>{n}</td></tr>')
        w('</table><br>')
    w('<h2>About this assessment</h2><p class="small">Sources were queried automatically and the results linked '
      'into one evidence graph. Each item was scored for how likely it is to belong to the principal rather '
      'than someone with a similar name; only confident items appear in this report. Every finding keeps its '
      'source, retrieval time and a copy of the evidence.</p>')
    w('<table class="small"><tr><th>Item</th><th>Detail</th></tr>')
    w(f'<tr><td>Sources used</td><td>{_e(", ".join(SOURCE_LABEL.get(c, c) for c in data["collectors"]) or "n/a")}</td></tr>')
    if data["unavailable"]:
        w(f'<tr><td>Sources not available</td><td>{_e(", ".join(sorted(data["unavailable"])))}</td></tr>')
    tasks = data["tasks"]
    failed = sum(tasks.get(s, 0) for s in ("error", "partial", "skipped_budget"))
    w(f'<tr><td>Checks run</td><td>{sum(tasks.values())} ({failed} incomplete: blocked sites, missing pages, '
      f'or limits)</td></tr>')
    w(f'<tr><td>Excluded</td><td>{data["excluded"]} items about other people (namesakes, relatives)</td></tr>')
    w(f'<tr><td>Awaiting review</td><td>{data["pending"]} lower-confidence leads not shown</td></tr>')
    w(f'<tr><td>Generated</td><td>{gen:%Y-%m-%d %H:%M %Z}</td></tr></table>')
    w('<p class="small muted">Absence of a finding is not proof that the information is not available '
      'elsewhere. Sites that block automated access could not be checked. Screenshots were captured when this '
      'report was generated; some sites show a sign-in or bot-check page to automated viewers, and pages may '
      'have changed since the finding was recorded.</p></section>')

    csp = "default-src 'none'; img-src data:; style-src 'unsafe-inline'"
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">"
            f"<title>Exposure assessment · {_e(eng['principal_name'])}</title><style>{CSS}</style></head><body>"
            + "\n".join(o) + "</body></html>")


# ---- PDF --------------------------------------------------------------------------------------------
def html_to_pdf(html_text: str, pdf: Path, browser: str, timeout: float = 120.0) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="shepard-pdf-"))
    try:
        src = tmp / "report.html"
        src.write_text(html_text, encoding="utf-8")
        out = tmp / "report.pdf"
        ok = _run_browser(browser, ["--no-pdf-header-footer", "--virtual-time-budget=3000",
                                    f"--print-to-pdf={out}", src.as_uri()], timeout)
        if not ok or not out.is_file() or out.stat().st_size < 1000:
            raise RuntimeError("the browser did not produce a PDF")
        pdf.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out, pdf)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def generate(store: Store, out: Path, screenshots: bool = True, max_shots: int = 40) -> dict:
    """Write the report to `out` (.pdf or .html). Returns a summary for the CLI / MCP tool."""
    return render_file(collect(store), out, screenshots, max_shots)


def render_file(data: dict, out: Path, screenshots: bool = True, max_shots: int = 40) -> dict:
    """Screenshots and PDF from already-collected data (no database access: safe in a worker thread)."""
    from .fsutil import restrict_file
    browser = find_browser()
    if out.suffix.lower() == ".pdf" and not browser:
        raise RuntimeError("PDF output needs Microsoft Edge or Google Chrome (or set SHEPARD_OSINT_BROWSER); "
                           "use an .html output path instead")
    shots: dict[str, str] = {}
    if screenshots and browser:
        shots = capture_all(data["findings"], browser, max_shots)
    doc = build_html(data, shots)
    if out.suffix.lower() == ".pdf":
        html_to_pdf(doc, out, browser)
    else:
        out.write_text(doc, encoding="utf-8")
    restrict_file(out)
    wanted = len({f.shot_url for f in data["findings"] if f.shot_url})
    return {"path": str(out), "findings": len(data["findings"]), "risks": len(data["risks"]),
            "screenshots": len(shots), "screenshots_wanted": min(wanted, max_shots) if screenshots else 0,
            "browser": bool(browser)}
