# SHEPARD-OSINT

**An LLM-driven OSINT harness for consented exposure assessments.**

SHEPARD-OSINT lets an AI investigator (Claude Code, or any MCP client) run a full open-source intelligence
assessment on a consenting principal: it pulls from social platforms, breach lists, data brokers, phone
intelligence, the open web, certificates and archives, links every finding into one evidence graph, scores
how likely each finding is to really belong to the principal (not a namesake), and writes a risk-first report.
The LLM does the investigating; the harness supplies the tools, keeps the evidence, and enforces consent,
scope and budget in code, not in the prompt.

```
Analyst ──► Claude Code (/investigate) ──► subagents: identity · web · records · skeptic
                     │  MCP (stdio)
                     ▼
             SHEPARD-OSINT harness ──► collectors: Maigret, holehe, HIBP, PDL, Twilio, Brave,
             (rules, scoring, queue)              pages, images/EXIF, crt.sh, Wayback, BBOT
                     │
                     ▼
        per-engagement SQLite DB + content-addressed evidence ──► report · live UI · exports
```

> **Authorized use only.** This tool is built for pre-authorized engagements where the principal has given
> full written consent. Every engagement is bound to the hash of a signed consent document, and the harness
> refuses to collect without it. Third parties (spouses, children, colleagues, namesakes) are logged but never
> investigated. You are responsible for complying with the laws and terms of service that apply to you.

---

## Contents
- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Running an investigation with Claude Code](#running-an-investigation-with-claude-code)
- [Live UI](#live-ui)
- [CLI reference](#cli-reference)
- [How it decides](#how-it-decides)
- [Collectors](#collectors)
- [Configuration](#configuration)
- [Safeguards](#safeguards)
- [Improvement loops](#improvement-loops)
- [Project layout](#project-layout)
- [Extending](#extending)
- [Tests](#tests)

## What it does
- **Agent-driven investigation.** An MCP server exposes one engagement as 13 tools (`run_source`,
  `search_web`, `read_page`, `record_finding`, `assess`, ...). A lead-investigator skill dispatches
  specialist subagents in parallel.
- **Entity resolution, not just collection.** Every selector, account, address and breach becomes an entity
  with a confidence score built from explainable evidence features (independent sources, links back to a seed,
  name and location matches, handle rarity, shared avatars, LLM and skeptic verdicts). Each score says *why*.
- **Best-first pivoting.** Likely-the-principal's leads on cheap, productive sources run first; weak or
  unverified leads wait for corroboration.
- **Associates logged, never expanded.** Relatives and colleagues are recorded per person with a relationship
  type, the verbatim evidence, and every selector already found, ready to expand if they consent later.
- **Risk-first reporting.** Home address exposure (with broker opt-outs), photo GPS, breaches, SIM-swap-prone
  phone lines, doxx-prone profiles, contested findings, changes since the last run, and an honest coverage
  section.
- **Live UI.** A local web page maps findings and relationships in real time, colour-coded by where each one
  was found.
- **Evidence you can defend.** Content-addressed captures, a hash-chained (optionally HMAC-signed) evidence
  manifest, re-verification, and at-rest sealing.
- **Gets better over time** without training on personal data: analyst labels tune the scoring weights,
  canary personas benchmark recall, and a site-health check down-weights unreliable sources.

## Requirements
- **Python 3.11+.** The core is standard-library only, so there is nothing to `pip install` to start.
- **Claude Code** for agent-driven investigations (any MCP client works).
- Optional tools and APIs; each collector switches on when its dependency is present:

| Add-on | Enables | Install / configure |
|---|---|---|
| Maigret | Username → accounts across ~3,000 sites | `pip install maigret` |
| holehe | Email → services it is registered on | `pip install holehe` |
| BBOT | Passive domain recon | `pipx install bbot` |
| ExifTool | Photo GPS, camera serials, authors | `exiftool` on `PATH` |
| Pillow | Perceptual image hashes | `pip install Pillow` |
| Anthropic SDK | LLM passes in batch `run --llm` mode | `pip install anthropic` + `ANTHROPIC_API_KEY` |
| cryptography | AES-256-GCM sealing (DPAPI is used otherwise on Windows) | `pip install cryptography` |
| Have I Been Pwned | Breach exposure | `HIBP_API_KEY` |
| People Data Labs | Data broker profile | `PDL_API_KEY` |
| Twilio Lookup | Carrier, line type, caller ID | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` |
| Brave Search | Web search | `BRAVE_API_KEY` |

Collectors whose dependency is missing are skipped and listed in the report's Coverage section; the MCP
`status` tool shows the agent which sources are available.

## Quick start
```powershell
git clone https://github.com/p0tatoH3ad/SHEPARD-OSINT.git
cd SHEPARD-OSINT
pip install maigret holehe            # optional, recommended

# 1. Create the engagement, bound to the signed consent document
python -m shepard_osint --db D:\engagements\jdoe.db init --principal "Jane Doe" --consent D:\consent\jdoe-signed.pdf --retention-days 90

# 2. Seed what the principal gave you
python -m shepard_osint --db D:\engagements\jdoe.db seed --email jane@example.com --username janedoe --domain janedoe.com --address "Austin, TX"

# 3. Open the live view (optional, separate terminal)
python -m shepard_osint --db D:\engagements\jdoe.db ui
```
Then either let the agent investigate (next section) or run the deterministic engine on its own:
```powershell
python -m shepard_osint --db D:\engagements\jdoe.db -v run --budget 10
python -m shepard_osint --db D:\engagements\jdoe.db report --out D:\engagements\jdoe-report.md
```

## Running an investigation with Claude Code
This repo is a ready-made Claude Code project:
- `.mcp.json` registers the `osint` MCP server, which serves the engagement named by `OSINT_ENGAGEMENT_DB`.
- `.claude/skills/investigate/` is the lead investigator's method.
- `.claude/agents/` holds the subagents it dispatches: `osint-identity` (usernames and accounts), `osint-web`
  (search and pages), `osint-records` (brokers, phone, breaches, registrations) and `osint-skeptic` (tries to
  break attributions). Each can use only the harness tools.

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\SHEPARD-OSINT\scripts\investigate.ps1" -Engagement D:\engagements\jdoe.db -Budget 10
```
The launcher works from any folder. It points the MCP server at the engagement, loads API keys saved with
`setx`, refreshes `PATH`, and starts Claude Code in **manual** permission mode, so sensitive steps
(data-broker pages, searches on the principal's email or phone) come to you as approval prompts instead of
being refused by auto mode's check. Install the CLI first if needed (`irm https://claude.ai/install.ps1 | iex`).
If you use plugins whose hooks run on Node.js, install Node.js too (`winget install OpenJS.NodeJS.LTS`).

Then type `/investigate`. The session holds the engagement lock, logs every tool call with provenance and
evidence, and writes the report next to the database. Run `ui` alongside to watch the graph grow.

**MCP tools**

| Tool | What it does |
|---|---|
| `status` | Principal, seeds and confirmed selectors, budget, available sources, associates |
| `find` / `entity` | Search the graph; full detail on one entity (score breakdown, chain, observations) |
| `run_source` | Run one source on one entity now (Maigret, PDL, HIBP, holehe, crt.sh, ...) |
| `search_web` | Web search; the query must contain a seed or confirmed selector |
| `read_page` | Fetch a page and read its text and links (kept as evidence; paged with `offset`) |
| `record_finding` | Record what a fetched page shows; the quote must appear verbatim on that page |
| `assess` | Resolver or skeptic judgement on an entity (feeds the score with a learned weight) |
| `mark_associate` | Move someone else's selector out of scope, with name and relationship |
| `queue` / `sweep` | See or run the deterministic queue for the obvious leads |
| `review_queue` / `report` | Items for the human analyst; write the Markdown report |

The rules live inside every tool: consent is re-checked on each call; third parties, namesakes and rejected
entities are refused; content-only leads cannot trigger paid or active sources; depth and budget are capped;
searches must contain a known selector; findings must quote a fetched page. The agent can move things *out*
of scope but never into it, and cannot set analyst labels.

## Client report (PDF)
**Example:** [docs/sample-exposure-assessment.pdf](docs/sample-exposure-assessment.pdf). The principal, sites and
records in it are fictional, and the screenshots are of mock pages.

```powershell
python -m shepard_osint --db D:\engagements\jdoe.db report --pdf                # writes jdoe-report.pdf beside the DB
python -m shepard_osint --db D:\engagements\jdoe.db report --out C:\out\jdoe.pdf --no-screenshots
python -m shepard_osint --db D:\engagements\jdoe.db report --out jdoe.html     # same report as one HTML file
```
The document a principal reads: a cover page with the overall exposure rating, a one-page summary (key numbers,
most important risks, where the information was found), the risks with recommended actions and clickable
opt-out links, then the findings grouped by source category in the live UI's colours. Pages and accounts get a
card with a link and a screenshot of the page; breaches, broker records and registrations sit in compact
tables. It closes with relatives and associates (recorded only) and a short method and coverage note.

Only **attributed** findings appear: seeds, analyst-confirmed items, and anything at or above the attribution
threshold, excluding namesakes and third parties. Label the review queue first for a complete report. The
`/investigate` agent's `report` tool writes the same PDF.

Rendering uses an installed Edge or Chrome in headless mode (set `SHEPARD_OSINT_BROWSER` to choose one).
Screenshots are taken when the report is built, each in a fresh, throwaway browser profile (no cookies or
logins), only for public http(s) addresses, at most `--max-screenshots` pages (default 40). Some sites show a
bot-check page to automated viewers; the report says so. The PDF is self-contained, sealed and purged with the
engagement, and git-ignored.

## Live UI
```powershell
python -m shepard_osint --db D:\engagements\jdoe.db ui [--port 8765] [--no-browser]
```
A local web page that updates in real time while the CLI or an agent session works the engagement, and where
you label findings to train the scoring.
- **Map view** (default): the principal in the centre with the seeds around it, then one group per source
  (social media, news, web pages, data brokers, breaches, registrations, phone, relatives...), each behind a
  labelled hub. Groups show up to 12 items, ordered by confidence; click "+N" or the hub for the rest. The map
  fits the window and re-arranges itself as findings arrive. Real provenance links appear for the selected item;
  the *Relationships*, *Rings* and *Tree* views show the full graph.
- **Where it was found, at a glance:** each tile carries the platform's logo (Instagram, Facebook, X, TikTok,
  Reddit, GitHub, Strava and about 45 more, from Simple Icons, CC0) or a symbol for brokers, breaches, news,
  phones, addresses and the rest; the border colour is the source category.
- **Less clutter:** low-confidence hits and flagged false positives are hidden until you switch them on;
  relatives/associates and plumbing (image hashes, search queries) have their own switches.
- **Training:** select an item and click **✓ Confirm**, **✗ False positive** or **Someone else** (keys C, X, N;
  U to undo), or label straight from the **Review** tab, which lists the items whose labels change the most.
  Scores update immediately. The **Training** tab counts your labels and **Retrain scoring now** refits the
  weights from them (20+ labels with both kinds; kept only if cross-validation improves, as with `tune`).
- **Panels:** detail (score explanation, chain, sources, evidence links), risks, associates, live activity,
  review, training and coverage.

It binds to `127.0.0.1` only, requires a per-session token, checks the `Host` header, reads through a read-only
connection and sends a strict Content-Security-Policy (`script-src 'self'`; cytoscape.js and the icons are
bundled). Its only writes are analyst labels and retraining, accepted only as JSON POSTs that carry the token in a
header and come from the page's own origin, so no link, form or other website can trigger them.

## CLI reference
`python -m shepard_osint --db <engagement.db> [-v] <command>`

| Command | Purpose |
|---|---|
| `init` | Create the engagement, bound to the SHA-256 of the signed consent document |
| `seed` | Add known selectors (`--email --phone --username --domain --name --address`, repeatable) |
| `run` | Work the queue best-first. `--llm` adds LLM passes; `--rounds`, `--budget`, `--threshold`, `--strong-threshold`, `--max-tasks`, `--retry-failed` |
| `monitor --stale-days 7` | Re-check sources older than N days, then run; the report shows what is new and what disappeared |
| `mcp` | Serve the engagement as MCP tools over stdio (`--budget`, `--collectors`, `--max-depth`, `--agent-floor`) |
| `ui` | Live local web view (`--port`, `--no-browser`) |
| `report --pdf` | Client report: a presentable PDF of the confident findings with links and page screenshots (see below) |
| `report --out x.md` | Analyst report: risks, changes, attributed findings with reasons and chains, associates, review queue, coverage |
| `status` / `entities` / `review` / `queue` | State; entities with scores; most decision-relevant unlabelled items; next tasks |
| `label REF --verdict confirmed\|rejected\|namesake\|unsure` | Analyst ground truth (`--note`) |
| `merge SRC DST` | Two entities are the same thing; provenance moves to DST |
| `associates [--show]` / `associate REF --name N --relationship R` | List third parties; attribute an entity to a named associate |
| `tune DB...` / `bench persona.json` / `health` | Improvement loops (see below) |
| `verify` / `manifest --out` / `export --out` | Re-hash evidence; hash-chained manifest; nodes/edges CSV + JSON for Gephi or Maltego |
| `seal` / `unseal` | Encrypt the DB and evidence into `<db>.sealed` and remove the plaintext; restore it |
| `close` / `purge --yes` | Stop further collection; delete everything once retention has passed |

`REF` is an entity id, an id prefix of 6+ characters, or `Type:value`.

Exit codes: `0` ok · `1` error · `3` finished with incomplete coverage (failed, partial, budget-skipped or
queued tasks, missing collectors, or LLM gaps). Treat `3` as "read the Coverage section first".

## How it decides
**Attribution** (`resolve.py`). Each entity's `confidence` is P(it belongs to the principal), combined in
log-odds from: the chain prior, independent sources and trusted paths, links back to a seed, profile name match
or mismatch, location match, handle rarity, an identical avatar to an anchored account, fuzzy-match and
unreliable-site penalties, and LLM resolver and skeptic verdicts. Per-feature contributions are stored and
shown as **Why**. Analyst labels override (confirmed 0.99, rejected or namesake 0.01); seeds are 1.0. Priors
are recomputed from parents, so rejecting a parent pulls down everything found only through it.

**Pivots** (`engine.py`). Nothing is expanded past `--max-depth`, from third parties, or from rejected or
namesake entities. Otherwise a collector runs when the entity is a seed or confirmed, or its confidence clears
the collector's floor and, for weak selector types, a second collector corroborates it (unless confidence ≥
`--strong-threshold`). Anything seen only in scraped content is marked **unverified**: passive fetchers may
read it, but paid or active sources wait for independent corroboration or an analyst label, so a planted page
cannot steer the harness onto someone else.

**Order.** Priority = confidence × collector value − depth − cost. The LLM planner can boost priorities but
cannot change policy.

**Rounds** (`run --llm`). Drain the queue → resolver adjudicates uncertain entities → skeptic challenges
confident, high-impact ones (doubtful ones become CONTESTED) → planner proposes searches, each required to
contain a known selector → rescore → repeat.

## Face matching
Optional: a face in a photo that matches the principal's own face is strong evidence that the account or page
using that photo is theirs. When it matches, the resolver adds `face_match` (default weight +3.0 log-odds;
+1.5 for a probable match), which also lifts the account that uses the photo.

```powershell
py -3.12 -m pip install opencv-python-headless        # once: any Python 3.11-3.13 with OpenCV
python -m shepard_osint face-setup                     # once: downloads + verifies the two models (~39 MB)
python -m shepard_osint --db D:\engagements\jdoe.db biometrics --consent D:\consent\jdoe-biometric.pdf
python -m shepard_osint --db D:\engagements\jdoe.db seed --photo D:\consent\jdoe-photo.jpg   # optional
python -m shepard_osint --db D:\engagements\jdoe.db faces       # or let runs / the agent do it
```

**Reference faces** (the principal's, at most 10): a photo they provided (`seed --photo`), images the analyst
confirmed, the profile photos of accounts the analyst confirmed, and the profile photos of at most 3 accounts an
agent assessed `strong_for` (and the skeptic did not doubt) whose confidence is at least 0.8 *without* any face
boost. A reference must show exactly one face. A photo that was matched never becomes a reference, and page
images never do, so a mistake or a planted page cannot snowball or make a stranger "the principal".
**What gets boosted:** the matching image and any account using it as its profile photo. Nothing else: a news page
that shows the principal's photo is not theirs. A match in a photo with several faces counts only as probable.
**When it runs:** after each round of `run`, after an agent's `strong_for` assessment, on the MCP `face_match`
tool, in the background after a Confirm/False positive in the UI, and with `faces`. Each pass also deletes results
that no longer apply (references changed; image now rejected or third-party).
**Thresholds:** SFace cosine score >= 0.60 is a match (+3.0), 0.45-0.60 probable (+1.5). OpenCV's published
same-person cut-off is 0.363; ours is stricter because each photo is compared with up to 10 references. On
public-domain test portraits, two photos of the same person scored 0.88 and a different person 0.13. A non-match
never lowers a score, and `tune` can only learn a face weight between 0 and 3.

**Safeguards.** Faces are biometric data; laws such as Illinois BIPA, Texas CUBI and the GDPR require explicit
written consent. So: a separate signed biometric consent document (refused if it is the engagement consent; the
engagement must be open), hash-checked on every pass and every rescore, so results stop counting the moment it is
missing or changed. `biometrics --revoke` turns it off, deletes every face result and compacts the database; a new
consent starts from no results. Only images already collected for the engagement are compared (no face search on
the web, nothing sent to any service); third parties' photos are never compared; face templates exist only in the
worker's memory and are never stored; only a score per photo is kept, sealed and purged with the engagement.
The harness cannot judge whether a document meets a law's requirements (purpose, retention schedule, written
release): that is the operator's responsibility. Third-party faces that appear in a candidate photo are processed
transiently, in memory, to find the principal's; nothing about them is kept.

**How:** OpenCV Zoo's YuNet detector (MIT) and SFace recognizer (Apache-2.0), pinned to a commit and verified by
SHA-256, run in a separate process (`face_worker.py`) under a Python with OpenCV >= 4.8.1 (the release that fixed
the libwebp image exploit; found automatically, or set `SHEPARD_OSINT_FACE_PYTHON`). The worker decodes untrusted
images, so it gets no secrets or proxy settings, has pixel, size and time limits, handles each image separately,
and works in batches; it is not otherwise sandboxed, so keep OpenCV updated.

## Collectors
| Name | Consumes → produces | Needs |
|---|---|---|
| `derive` | Email → username (weak), domain (third party) | — |
| `crtsh` | Domain → subdomains from certificate transparency | network |
| `wayback` | Domain → archived URLs | network |
| `bbot` | Domain → subdomains, emails, URLs, social links (passive only) | BBOT |
| `hibp` | Email → breaches (metadata only) | `HIBP_API_KEY` |
| `holehe` | Email → registered services | holehe |
| `maigret` | Username → accounts, plus names, locations, links, avatars | Maigret |
| `pdl` | Email/Phone → broker profile: names, emails, phones, addresses, employer | `PDL_API_KEY` |
| `twilio` | Phone → carrier, line type, caller-ID name | Twilio credentials |
| `search` | Name/Email/Username/Phone/Query → result URLs | `BRAVE_API_KEY` |
| `page` | URL/Account → capture; emails, phones, profile links | network |
| `image` | Image URL → content hashes (identical avatars link accounts) | network |
| `exif` | Image URL → GPS, camera serial, author | ExifTool |
| `llm_extract` | URL/Account → names, addresses, employers, handles, relationships, with verbatim quotes | `--llm` + Anthropic SDK |

## Configuration
| Variable | Purpose |
|---|---|
| `OSINT_ENGAGEMENT_DB` | Engagement served by the MCP server (used by `mcp` when `--db` is not given) |
| `OSINT_BUDGET_USD` | Spend cap for the Claude Code session (default 10) |
| `SHEPARD_OSINT_HOME` | Learned weights, site health and history (default `~/.shepard-osint`; no personal data) |
| `SHEPARD_OSINT_MANIFEST_KEY` | HMAC-sign evidence manifests |
| `SHEPARD_OSINT_PASSPHRASE` | Passphrase for `seal`/`unseal` without a prompt |
| `OSINT_LLM_MODEL_<ROLE>` | Model per role: `EXTRACTOR` (default `claude-haiku-5-5`), `RESOLVER`, `SKEPTIC`, `PLANNER` (default `claude-opus-5-5`) |
| `BRAVE_COST_USD`, `PDL_COST_USD`, `TWILIO_COST_USD` | Per-call cost used for budgeting |
| API keys | `HIBP_API_KEY`, `PDL_API_KEY`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `BRAVE_API_KEY`, `ANTHROPIC_API_KEY` |

Keys are read from the environment only and are stripped from every subprocess the harness starts. On
Windows the MCP server also reads keys saved with `setx` directly from the user registry, and the launcher
removes them from Claude Code's environment, so commands the agent runs never inherit them.

## Safeguards
- **Consent gate.** Collection stops if the consent document is missing or changed, the engagement is closed,
  or retention has passed. Consent is re-checked during runs and on every MCP call.
- **Third parties.** Anything reached through a third party is flagged and never pivoted; only seeding or an
  analyst `confirmed` label clears it. Relationships are recorded only when a source states them, never
  inferred from a shared surname.
- **No credential use.** Breach data is metadata only; passwords are never fetched, stored or tried. No logins,
  no sock-puppet accounts.
- **Faces only with biometric consent, only against the principal.** Face matching is off unless the engagement
  records a separate signed biometric consent; it compares photos the harness already collected with the
  principal's reference faces, never searches the web by face, never compares third parties' photos, and stores
  no face templates (see *Face matching*).
- **Safe fetching.** Open-web fetches are http(s) only, must resolve to public addresses (no localhost, private
  ranges, cloud metadata, NAT64 or mapped tricks), pin the resolved IP, re-check every redirect, and cap size
  and time. Keyed APIs are https-only with host allow-lists.
- **Subprocesses** run without a shell, with validated inputs after `--` and secrets stripped from their
  environment. BBOT runs passive-only.
- **LLM hygiene.** Scraped text is fenced as untrusted with a per-call nonce; outputs are schema-constrained;
  extracted findings survive only if their quote is verbatim on the page.
- **Data at rest.** Databases, evidence and reports contain personal data and are git-ignored. `seal` encrypts
  an engagement between sessions; keep engagements on an encrypted volume as well.
- **One writer.** A `<db>.lock` file stops two runs or sessions driving one engagement.
- **Agents use the harness, not the files.** `.claude/settings.json` (committed) denies every Claude Code
  session and subagent in this project direct access to engagement data, so the MCP tools' rules cannot be
  sidestepped: no `Read`/`Edit` of `*.db`, journals, `*_evidence/` or `*.sealed` anywhere on disk; no edits to
  reports, locks or consent files; no `sqlite3` or `python -m shepard_osint` through Bash or PowerShell. Deny
  rules apply in every permission mode and override any allow rule. Run CLI commands (`init`, `seed`, `label`,
  `ui`, ...) in your own terminal. These rules stop Claude Code's tools, not arbitrary programs; for a hard
  boundary, keep engagements on an encrypted volume outside any folder an agent works in.

## Improvement loops
What improves is stored in `SHEPARD_OSINT_HOME` and contains only weights, site names and metrics. Engagement
data never leaves its database, so `purge` really deletes it.
- **`tune`** refits resolver weights from analyst labels across engagements (regularised logistic regression),
  accepted only if 5-fold cross-validated log-loss improves. Reports precision, recall, false-attribution rate,
  Brier score and calibration error.
- **`bench persona.json`** runs a consenting canary identity end to end and scores recall and namesake false
  positives:
  ```json
  {"name": "Canary One", "consent": "canary1-consent.pdf", "seeds": {"username": ["canary_handle"]},
   "expected": [{"type": "Account", "value": "https://github.com/canary_handle"}],
   "negatives": [{"type": "Account", "value": "https://example.social/canary_handle"}]}
  ```
- **`health`** runs Maigret on random never-registered usernames; sites that "find" them are down-weighted.
  Run it weekly.

Scheduled monitoring on Windows:
```powershell
schtasks /Create /SC WEEKLY /TN "shepard-monitor-jdoe" /TR "python -m shepard_osint --db C:\engagements\jdoe.db monitor --stale-days 7"
```

## Project layout
```
shepard_osint/
  __main__.py        CLI
  mcp_server.py      MCP server (the agent's tool layer)
  engine.py          queue, pivot policy, rounds
  resolve.py         attribution scoring and explanations
  assess.py          LLM resolver, skeptic and planner
  llm.py             Anthropic client wrapper (structured outputs, cost tracking)
  db.py              SQLite engagement store
  evidence.py        content-addressed evidence store
  risk.py, report.py risk rules and the Markdown report
  exports.py, seal.py manifests, graph export, encryption at rest
  evaluate.py        tune, bench, health
  sources.py         source categories for the UI
  collectors/        one module per source
  ui/                live view server and static page
.claude/             /investigate skill, the four subagents, deny rules (settings.json)
.mcp.json            registers the MCP server for Claude Code
tests/               unittest suite (offline)
shepard-osint-research.md  background research on tools and methods
```

## Extending
Add a collector by subclassing `Collector` in `shepard_osint/collectors/`: set `name`, `consumes`, and
`allowed_hosts` (keyed APIs) or use `fetch_public` (open web); optionally `cost_usd`, `value`,
`min_confidence`, `requires_corroboration`; implement `async run(etype, value)` returning
`Result(hits, warnings, stats)`; register it in `collectors/__init__.py`. Raise on failure and warn when results
are truncated: never return an empty list for "the source didn't answer properly".

## Tests
```powershell
python -m unittest discover -s tests -t .
```
The suite runs offline; network, API and LLM calls are faked.
