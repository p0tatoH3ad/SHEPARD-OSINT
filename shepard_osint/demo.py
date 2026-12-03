"""`shepard demo`: a complete, fictional engagement to explore the live UI and the client PDF in two minutes.

Everything is invented: the principal "Alex Morgan Rivera", every handle, address, phone, breach and page.
Nothing is fetched: findings come from a built-in fixture source, and the PDF's page screenshots are of mock
pages generated locally (generic styling, no real site's branding). Platform logos in the UI come from the
bundled icon set. No consent document, API key or network access is needed.
"""
from __future__ import annotations

import asyncio
import base64
import shutil
import tempfile
from pathlib import Path

from .collectors.base import Collector
from .config import home
from .db import Store
from .engine import Engine, EngineConfig, evidence_dir_for
from .evidence import EvidenceStore
from .models import EntityType as T, Hit, Result

MARKER = ".shepard-demo"
PRINCIPAL = "Alex Morgan Rivera"
HANDLE = "shepard-demo-principal"  # fictional; contains a hyphen most platforms do not allow


class Fixture(Collector):
    """Offline stand-in for a real source: returns fixed, fictional results."""
    min_interval = 0.0

    def __init__(self, name, consumes, table, **attrs):
        super().__init__()
        self.name, self.consumes, self.table = name, consumes, table
        for k, v in attrs.items():
            setattr(self, k, v)

    def available(self):
        return True, ""

    async def run(self, etype, value):
        out = self.table.get(value, [])
        return out if isinstance(out, Result) else list(out)


def _sources() -> list[Collector]:
    social = ["instagram.com", "x.com", "tiktok.com", "github.com", "reddit.com/user", "strava.com/athletes",
              "pinterest.com", "threads.net/@", "spotify.com/user", "medium.com/@", "letterboxd.com", "twitch.tv"]
    hits = [Hit(T.ACCOUNT, f"https://{s}{'' if s.endswith('@') else '/'}{HANDLE}", "HAS_ACCOUNT",
                0.92 if i < 8 else 0.6 if i < 10 else 0.35) for i, s in enumerate(social)]
    hits[0].children = [Hit(T.PERSON, PRINCIPAL, "PROFILE_NAME", 0.85), Hit(T.ADDRESS, "Austin, TX", "PROFILE_LOCATION", 0.7)]
    hits.append(Hit(T.ACCOUNT, "https://chess.com/member/" + HANDLE, "HAS_ACCOUNT", 0.6,
                    children=[Hit(T.PERSON, "Alejandro Rivas", "PROFILE_NAME", 0.85)]))
    email = "alex.rivera@mailbox.example"
    return [
        Fixture("maigret", {T.USERNAME}, {HANDLE: hits}),
        Fixture("hibp", {T.EMAIL}, {email: [
            Hit(T.BREACH, f"{n} ({y})", "IN_BREACH", 1.0, raw={"BreachDate": f"{y}-{m}", "DataClasses": d})
            for n, y, m, d in (("ShopRight", 2021, "03-02", ["Email addresses", "Passwords", "Physical addresses"]),
                               ("FitTrack", 2023, "08-19", ["Email addresses", "Geographic locations"]),
                               ("ForumHub", 2019, "06-11", ["Email addresses", "Phone numbers"]))]}),
        Fixture("pdl", {T.EMAIL}, {email: [
            Hit(T.ADDRESS, "4417 Larkspur Lane, Austin, TX 78745", "BROKER_HOME_ADDRESS", 0.9),
            Hit(T.PHONE, "+15125550142", "BROKER_PHONE", 0.9), Hit(T.ORG, "Brightline Robotics", "BROKER_EMPLOYER", 0.9),
            Hit(T.EMAIL, "arivera@brightline.example", "BROKER_EMAIL", 0.9)]}),
        Fixture("holehe", {T.EMAIL}, {email: [
            Hit(T.ACCOUNT, f"{s} (registered: {email})", "REGISTERED_ON", 0.95)
            for s in ("musicstream.example", "rideshare.example", "photoprint.example")]}),
        Fixture("twilio", {T.PHONE}, {"+15125550142": Result(
            [Hit(T.ORG, "Lonestar Wireless", "PHONE_CARRIER", 0.95)], [], {"line_type": "mobile"})}),
        Fixture("search", {T.PERSON}, {PRINCIPAL: [
            Hit(T.URL, "https://austintechdaily.example/2026/03/robotics-startup-names-new-cto", "SEARCH_RESULT", 0.9,
                raw={"title": "Robotics startup Brightline names new CTO",
                     "snippet": "Alex Rivera, who joins from a Denver drone company, will lead the engineering team..."}),
            Hit(T.PERSON, "Jordan Rivera", "MENTIONS_SPOUSE", 0.5, third_party=True, belongs_to="Jordan Rivera",
                relationship="spouse_partner")]}, requires_corroboration=False),
    ]


_MOCK = """<!doctype html><html><head><meta charset="utf-8"><style>
body{{margin:0;font-family:Segoe UI,Arial,sans-serif;background:{bg};color:{fg}}}
.bar{{height:56px;background:{bar};color:#fff;display:flex;align-items:center;padding:0 28px;font:700 20px Segoe UI}}
.wrap{{max-width:1100px;margin:28px auto;padding:0 28px}} .av{{width:110px;height:110px;border-radius:50%;
background:{bar};display:grid;place-items:center;color:#fff;font:700 40px Segoe UI}} .row{{display:flex;gap:26px;align-items:center}}
.tile{{height:140px;border-radius:10px;background:{tile}}} .grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:24px}}
</style></head><body><div class="bar">{site} &middot; demo</div><div class="wrap"><div class="row"><div class="av">AR</div>
<div><h1 style="margin:0 0 6px">{title}</h1><div>{sub}</div></div></div><div class="grid"><div class="tile"></div>
<div class="tile"></div><div class="tile"></div></div></div></body></html>"""


def _mock_shots(urls: list[str], browser: str, tmp: Path) -> dict[str, str]:
    from .briefing import _run_browser
    palette = [("#fafafa", "#111", "#c13584", "#ddd"), ("#0f1720", "#e6edf3", "#1f6feb", "#1c2430"),
               ("#f4f6f8", "#111", "#fc5200", "#e5e7eb"), ("#fff", "#111", "#1f2937", "#e5e7eb")]
    out = {}
    for i, url in enumerate(urls[:8]):
        bg, fg, bar, tile = palette[i % len(palette)]
        site = url.split("/")[2]
        page = tmp / f"mock{i}.html"
        page.write_text(_MOCK.format(bg=bg, fg=fg, bar=bar, tile=tile, site=site, title=PRINCIPAL,
                                     sub="Fictional demo profile"), encoding="utf-8")
        img = tmp / f"mock{i}.jpg"
        _run_browser(browser, ["--window-size=1280,900", "--force-device-scale-factor=0.5",
                               f"--screenshot={img}", page.as_uri()], 40)
        if img.is_file():
            out[url] = "data:image/jpeg;base64," + base64.b64encode(img.read_bytes()).decode()
    return out


def build(folder: Path | None = None) -> Path:
    """Create (or recreate) the demo engagement. Returns its database path."""
    folder = folder or home() / "demo"
    if folder.exists():
        if not (folder / MARKER).is_file():
            raise RuntimeError(f"{folder} exists and is not a demo folder; refusing to replace it")
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    (folder / MARKER).write_text("fictional demo engagement; safe to delete\n", encoding="utf-8")
    consent = folder / "demo-consent.txt"
    consent.write_text("DEMO ONLY: fictional principal, no real person. Not a consent for any real assessment.\n",
                       encoding="utf-8")
    db = folder / "demo.db"
    store = Store(db)
    try:
        store.create_engagement(PRINCIPAL, consent, 30)
        eng = Engine(store, EvidenceStore(evidence_dir_for(db)), _sources(), EngineConfig(strong_threshold=0.75),
                     weights=None)
        for t, v in ((T.USERNAME, HANDLE), (T.EMAIL, "alex.rivera@mailbox.example"), (T.PERSON, PRINCIPAL)):
            eng.seed(t, v)
        asyncio.run(eng.run())
        store.set_label(store.resolve_ref(f"Account:https://chess.com/member/{HANDLE}")["id"], "namesake")
        store.set_label(store.resolve_ref(f"Account:https://instagram.com/{HANDLE}")["id"], "confirmed")
        store.ensure_associate("Jordan Rivera", "spouse_partner", "austintechdaily.example: 'with spouse Jordan'")
        eng.resolver.rescore_all()
    finally:
        store.close()
    return db


def pdf(db: Path) -> Path | None:
    from .briefing import build_html, collect, find_browser, html_to_pdf
    browser = find_browser()
    if not browser:
        return None
    store = Store(db)
    try:
        data = collect(store)
    finally:
        store.close()
    tmp = Path(tempfile.mkdtemp(prefix="shepard-demo-"))
    try:
        shots = _mock_shots([f.shot_url for f in data["findings"] if f.shot_url], browser, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    doc = build_html(data, shots).replace(
        "<body>", '<body><div style="position:fixed;top:0;right:0;font:700 8pt Segoe UI;color:#b91c1c;'
                  'letter-spacing:.12em">DEMO &middot; FICTIONAL DATA</div>', 1)
    out = db.with_name("demo-report.pdf")
    html_to_pdf(doc, out, browser)
    return out
