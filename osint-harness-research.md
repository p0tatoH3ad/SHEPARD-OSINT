# OSINT Harness: Tools, Methods & Architecture

Research brief, 2026-12-01. Purpose: a harness that collects from many sources, chains hits into new pivots (in the style of the agentic recon loop in frameworks like ARTEX), and writes everything to a local, per-engagement database. Use case: consented exposure assessments of principals/POIs.

---

## 1. The chaining pattern to copy

ARTEX and its peers (Hexstrike, CAIRN) all run the same core loop: **the LLM picks an action → the framework runs it → the result becomes input for the next decision.** BBOT and SpiderFoot do the same thing without an LLM: every module emits typed *events*, and any module that accepts that event type picks it up and emits more events. That recursion is what makes "chaining" work.

The best design combines both:

| Layer | Role | Borrowed from |
|---|---|---|
| **Deterministic event bus** | Typed events (`EMAIL`, `USERNAME`, `PHONE`, `DOMAIN`, `IMAGE`, `PERSON_NAME`, `ADDRESS`, `ORG`, `URL`…) are routed to every collector that consumes that type. Cheap, repeatable, auditable. | BBOT / SpiderFoot |
| **LLM planner** | Reads the graph so far, decides which low-confidence leads are worth pivoting on, writes disambiguation hypotheses, reads unstructured pages (bios, PDFs, posts) and pulls out entities. | ARTEX-style agent loop |
| **Reporter** | Turns the graph into a findings report: exposures ranked by risk, with the full provenance chain for each. | ARTEX planner/worker/reporter split |

**Why both:** a pure-LLM loop is expensive, non-deterministic, and goes off on tangents. A pure module loop explodes the graph (every common username matches thousands of strangers). The deterministic layer does the bulk of the collection; the LLM does triage and extraction.

### Pivot rules (the core of the chaining)
- **Every finding carries provenance:** which event produced it, which collector, source URL, timestamp, raw response hash.
- **Confidence scoring on every entity**, and on every *link*. Pivot only from entities above a threshold (e.g. ≥0.7). Below that, they stay in the graph as "candidates" for an analyst or LLM to confirm.
- **Pivot depth & budget:** hard caps on hops from the seed (3–4 is typical) and on API spend per engagement. Without this, the graph balloons and false positives compound: one wrong username match drags in a stranger's whole footprint.
- **Strong vs weak selectors:** an email, phone, or unique handle is a strong pivot. A common name, city, or generic username is weak and needs ≥2 corroborating selectors before it is merged with the subject.
- **Dedup/canonicalise before pivoting** (lowercase emails, E.164 phones, normalised URLs, punycode domains), so the same selector isn't collected twice.

---

## 2. Recommended tool stack

### Orchestration / frameworks to build on (or crib from)
| Tool | Use | Notes |
|---|---|---|
| **BBOT** (Black Lantern Security) | Best open-source model for a recursive, typed event engine. Python library (`Scanner().start()` yields events); Neo4j output module. | Infra-focused, but its event/module architecture is the cleanest template to copy. |
| **SpiderFoot** (OSS) | 200+ modules, CLI + REST API, many people-centric modules (email, username, breach, social). | Good source of module logic even if you don't run it directly. |
| **Maltego** | Visual link analysis; analyst review layer. | Paid tiers for serious use. Treat it as the analyst UI, not the engine. |
| **Recon-ng** | Modular, DB-backed recon. | Older, but its workspace-per-engagement DB model is a good pattern. |

### Person-centric collectors (verify maintenance before relying on any)
| Selector → | Tools |
|---|---|
| **Username → accounts** | **Maigret** (actively maintained, 3,000+ sites, recursive: extracts new usernames/links from profiles it finds), Sherlock, WhatsMyName dataset |
| **Email → accounts / exposure** | Holehe (maintenance status is disputed; check commits), *user-scanner* (newer, reportedly maintained), GHunt (Google accounts), **Have I Been Pwned API** (breach exposure) |
| **Phone** | PhoneInfoga, carrier/line-type lookups (e.g. Twilio Lookup, Numverify) |
| **Domains / infra the principal owns** | BBOT, Amass, subfinder, crt.sh (cert transparency), WHOIS history (WhoisXML, DomainTools), SecurityTrails |
| **Images / face / geolocation** | Reverse image search (Google Lens, Yandex, Bing, TinEye), EXIF extraction (exiftool), PimEyes or FaceCheck for face search (consent-dependent and jurisdiction-sensitive), GeoSpy-style geolocation |
| **Web / archives** | Wayback Machine CDX API, archive.today, Common Crawl, Google/Bing/Brave search APIs with dorks |
| **Unstructured text → entities** | LLM extraction (best), plus spaCy NER as a cheap pre-filter |
| **Records & corporate** | OpenCorporates, SEC EDGAR, state SOS business filings, court records (PACER/CourtListener), property records, people-search/data-broker sites (this is usually the biggest exposure finding for principals) |
| **Social platforms** | Official APIs where available (X API, Reddit, YouTube, Bluesky AT Protocol, Telegram public channels); otherwise Playwright with a real browser profile |
| **Code / dev footprint** | GitHub API (commits leak emails), GitLab, PyPI/npm maintainers, paste-site monitors |

### Paid aggregators worth evaluating
OSINT Industries, Epieos, Intelligence X, DeHashed, Social Links, Shadow Dragon (SocialNet), Pipl. They save a lot of collector-maintenance time; wrap each as one more collector on the event bus.

---

## 3. Data model & local database

### Use a FollowTheMoney-style model
OCCRP's **FollowTheMoney (FtM)** schema (behind Aleph and OpenSanctions) is the best existing model for this domain:
- Entities have typed **schemata** (`Person`, `Organization`, `Email`-like properties, `Address`, `Ownership`, `Family`, `Associate`, `UnknownLink`…).
- **Relationships are entities themselves** (an `Ownership` references owner + asset), so links can carry dates, sources, and confidence.
- **Entity resolution:** merged entities keep a `referents` list of every source entity folded into them. Merges can be audited and undone.

You can use the `followthemoney` Python package directly, or mirror its ideas in your own schema.

### Storage recommendation
- **SQLite (one file per engagement)** as the system of record: portable, zero-ops, easy to encrypt (SQLCipher) and archive or destroy at engagement close.
- **Kùzu (embedded graph DB) or Neo4j** as an optional graph view for path queries ("how is the principal connected to X?"). Export from SQLite; don't make the graph the source of truth.
- **Raw evidence store:** content-addressed folder (`evidence/<sha256>`) for HTML, screenshots, JSON responses, so every claim can be traced back to its source.

### Starter schema (SQLite)
```sql
CREATE TABLE engagement (
  id TEXT PRIMARY KEY, principal_name TEXT, consent_doc_sha256 TEXT,
  consent_signed_at TEXT, created_at TEXT, closed_at TEXT, retention_until TEXT
);

CREATE TABLE entity (
  id TEXT PRIMARY KEY,              -- uuid
  engagement_id TEXT REFERENCES engagement(id),
  schema TEXT NOT NULL,             -- Person, Email, Username, Phone, Domain, Address, Org, Image, Account, URL
  value TEXT NOT NULL,              -- canonicalised selector
  confidence REAL DEFAULT 0.5,
  is_subject INTEGER DEFAULT 0,     -- 1 = the consenting principal
  is_third_party INTEGER DEFAULT 0, -- family, associates, strangers sharing a selector
  merged_into TEXT REFERENCES entity(id),
  first_seen TEXT, last_seen TEXT,
  UNIQUE(engagement_id, schema, value)
);

CREATE TABLE link (
  id TEXT PRIMARY KEY,
  src TEXT REFERENCES entity(id), dst TEXT REFERENCES entity(id),
  rel TEXT NOT NULL,                -- HAS_ACCOUNT, USES_EMAIL, LIVES_AT, OWNS, RELATIVE_OF, SAME_AS...
  confidence REAL, observation_id TEXT REFERENCES observation(id)
);

CREATE TABLE observation (           -- provenance for everything
  id TEXT PRIMARY KEY,
  collector TEXT, collector_version TEXT,
  input_entity TEXT REFERENCES entity(id),   -- the hit that triggered this pivot
  source_url TEXT, retrieved_at TEXT,
  evidence_sha256 TEXT, raw_json TEXT
);

CREATE TABLE task (                  -- the pivot queue
  id TEXT PRIMARY KEY, entity_id TEXT, collector TEXT,
  depth INTEGER, status TEXT,       -- queued, running, done, skipped_budget, skipped_low_conf
  cost_usd REAL, created_at TEXT, finished_at TEXT
);

CREATE TABLE finding (               -- reporter output: exposures ranked
  id TEXT PRIMARY KEY, engagement_id TEXT, severity TEXT, title TEXT,
  description TEXT, remediation TEXT, entity_ids TEXT  -- JSON array
);
```
The `observation.input_entity` column *is* the chain: walk it backwards from any finding to see exactly how the harness got there.

---

## 4. Harness architecture

```
seed selectors (name, emails, phones, handles, domains)
        │
        ▼
 ┌─────────────┐   typed events   ┌──────────────┐
 │ task queue  │ ───────────────▶ │  collectors  │ (async, rate-limited, cached)
 │ (SQLite)    │ ◀─────────────── │  (plugins)   │
 └─────────────┘   new entities   └──────────────┘
        │                                │ raw evidence
        ▼                                ▼
 ┌─────────────┐                  evidence/<sha256>
 │ resolver    │ canonicalise → dedup → score → merge (FtM referents)
 └─────────────┘
        │  low-confidence / unstructured
        ▼
 ┌─────────────┐  decides pivots, extracts entities from pages,
 │ LLM planner │  writes disambiguation notes, respects budget/depth
 └─────────────┘
        ▼
 ┌─────────────┐
 │  reporter   │ → findings, provenance chains, remediation (opt-outs, takedowns)
 └─────────────┘
```

Implementation notes:
- **Python + asyncio** (most OSINT tooling is Python; Maigret, BBOT, and FtM are all importable). Collector = class with `consumes: set[EventType]`, `produces`, `async def run(entity)`.
- **Expose collectors as MCP tools** too, so a Claude-based planner can call them directly with the same plugin code.
- **Caching layer** keyed on `(collector, canonical_input)` with TTLs, so re-runs are cheap and you don't hammer sources.
- **Per-source rate limits and polite crawling;** use official APIs before scraping. Playwright for JS-heavy sites.
- **Secrets** (API keys) in an OS keychain or `.env` excluded from engagement archives.
- **Re-run / diff mode:** re-run an engagement monthly and diff the DB, so you can show the principal what's new or what remediation removed.

---

## 5. Methodology guardrails (these also improve result quality)

- **Consent covers the principal, not everyone the graph touches.** Pivots will pull in family, associates, and strangers who share a username. Tag them `is_third_party`, collect only what's needed to describe the principal's exposure (e.g. "your spouse's profile reveals your home address"), and don't recursively build out their footprints. Privacy law (GDPR, CCPA/CPRA, state data-broker laws) applies to them regardless of the principal's consent. The depth/budget caps in §1 enforce this naturally.
- **Breach data:** record *that* a selector appears in a breach (source, date, data classes). Don't store or test recovered passwords; for exposure work, a `credential_exposed: true` flag says the same thing without the liability.
- **Stay passive and unauthenticated:** no account takeover checks that trigger password resets, no sock-puppet friending, no logged-in scraping that breaks ToS. Holehe-style checks that use "forgot password" flows can notify the principal's accounts; document that in the consent.
- **Store the consent document hash** on the engagement row and refuse to start a run without it. That's your audit trail if a finding is ever questioned.
- **Retention:** set `retention_until` and auto-destroy (or encrypted-archive) the engagement DB and evidence folder.

---

## 6. Build order

1. Engagement + SQLite schema + evidence store + task queue.
2. Five high-yield collectors: Maigret (username), HIBP (email), crt.sh/WHOIS (domains), search-engine dorks, Wayback CDX.
3. Resolver with canonicalisation and confidence scoring.
4. LLM planner (Claude via tool use / MCP) for pivot triage and unstructured-page extraction.
5. Reporter: findings with provenance chains + remediation (data-broker opt-outs are usually the top deliverable).
6. Graph export (Kùzu/Neo4j) and Maltego import for analyst review.
7. Add paid aggregators as collectors once the core loop is stable.

---

## Sources
- [ARTEX agentic offensive frameworks (Stingrai)](https://www.stingrai.io/blog/artex-agentic-offensive-frameworks-2026)
- [ExtraHop maps ARTEX network behaviors](https://letsdatascience.com/news/extrahop-maps-network-behaviors-of-artex-agentic-attack-fram-bd5e78dd)
- [TrustedSec: Accuracy through volume of fire](https://trustedsec.com/blog/accuracy-through-volume-of-fire)
- [ARTEX overview (undercodetesting)](https://undercodetesting.com/autonomous-agentic-ai-penetration-testing-and-modern-threat-vectors-with-artex-video/)
- [Starlog: artex recon tool writeup](https://starlog.is/articles/developer-tools/panda0x123-artex-ymh)
- [BBOT on PyPI](https://pypi.org/project/bbot/1.0.5.1563rc0/)
- [Maltego vs SpiderFoot 2026](https://ethicalhacking.ai/compare/maltego-vs-spiderfoot)
- [SpiderFoot vs Maltego: workflow maturity](https://www.osint.it.com/articles/spiderfoot-vs-maltego-breadth-structure-and-workflow-maturity)
- [Wiz: OSINT tools 2026](https://wiz.io/academy/osint-tools)
- [FollowTheMoney docs (Aleph)](https://docs.aleph.occrp.org/developers/explanation/followthemoney)
- [FollowTheMoney graph export](https://followthemoney.readthedocs.io/graph.html)
- [OpenSanctions entity structure](https://www.opensanctions.org/docs/entities/)
- [Maigret on GitHub](https://github.com/soxoj/maigret)
- [Maigret docs](https://maigret.readthedocs.io/_/downloads/en/latest/pdf/)
- [Holehe status / user-scanner (DEV)](https://dev.to/the_king89/rip-holehe-why-user-scanner-is-the-new-king-of-email-osint-2cff)
