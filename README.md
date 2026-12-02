# SHEPARD-OSINT

SHEPARD-OSINT is a consent-gated OSINT harness for exposure assessments of a consenting principal. Collectors emit typed hits;
the engine resolves them into entities in a per-engagement SQLite database, scores how likely each one is
to be the principal's (not a namesake's), and chains the likely ones into new pivots, best lead first. An
optional LLM layer reads pages, adjudicates uncertain matches, challenges confident ones and plans next
steps. Reports lead with risks and remediation, explain every score, and state plainly where coverage is
incomplete. Core is standard-library only (Python 3.11+); tools and APIs are optional add-ons.

## Agent-driven investigations (the harness)
An LLM investigator drives the engagement; the harness is its tool layer and its rules. `python -m shepard_osint
--db <engagement.db> mcp` serves one engagement as MCP tools (stdio). Claude Code, or any MCP client, connects and
investigates:

| Tool | What it does |
|---|---|
| `status` | Principal, seeds and confirmed selectors, budget, available sources, associates |
| `find` / `entity` | Search the graph; full detail on one entity (score breakdown, chain, what was found on it, observations) |
| `run_source` | Run one source on one entity now (Maigret, PDL, HIBP, holehe, crt.sh, ...) |
| `search_web` | Web search; must contain a seed or confirmed selector |
| `read_page` | Fetch a page and read its text and links (kept as evidence; paged with `offset`) |
| `record_finding` | Record what a fetched page shows; the quote must be verbatim on that page |
| `assess` | Resolver or skeptic judgement on an entity (feeds the score with a learned weight) |
| `mark_associate` | Move someone else's selector out of scope, with name and relationship |
| `queue` / `sweep` | See or run the deterministic queue (standard rules) for the obvious leads |
| `review_queue` / `report` | Items for the human analyst; write the Markdown report |

The rules are enforced inside every tool, not in the prompt: consent checked on every call; third parties,
namesakes and rejected entities refused; content-only leads refused by paid/active sources; depth and budget
limits; searches must contain a known selector; findings must quote a fetched page; the agent can move things out
of scope but never into it, and cannot write analyst labels. Every call is logged with provenance and evidence.

**Investigators** (Claude Code, this folder): `.mcp.json` registers the server; `.claude/skills/investigate` is
the lead investigator's method; `.claude/agents/` holds the subagents it dispatches in parallel:
`osint-identity` (usernames and accounts), `osint-web` (search and pages), `osint-records` (brokers, phone,
breaches, registrations) and `osint-skeptic` (tries to break attributions). Each subagent can use only the
harness tools.

```powershell
python -m shepard_osint --db D:\engagements\jdoe.db init --principal "Jane Doe" --consent D:\consent\jdoe.pdf
python -m shepard_osint --db D:\engagements\jdoe.db seed --email jane@example.com --username janedoe
$env:OSINT_ENGAGEMENT_DB = "D:\engagements\jdoe.db"; $env:OSINT_BUDGET_USD = "10"; claude
```
Then, in Claude Code: `/investigate`. The session holds the engagement lock; the report lands next to the DB.

The CLI below runs the same engine without an agent: batch runs, scheduled monitoring, review and labelling,
tuning, sealing.

## Usage
```powershell
python -m shepard_osint --db engagements\jdoe.db init --principal "Jane Doe" --consent consent\jdoe-signed.pdf --retention-days 90
python -m shepard_osint --db engagements\jdoe.db seed --email jane@example.com --username janedoe --domain janedoe.com --address "Austin, TX"
python -m shepard_osint --db engagements\jdoe.db -v run --budget 10
python -m shepard_osint --db engagements\jdoe.db review
python -m shepard_osint --db engagements\jdoe.db label 3f5917ad --verdict namesake --note "different city, different employer"
python -m shepard_osint --db engagements\jdoe.db report --out engagements\jdoe-report.md
```

| Command | Purpose |
|---|---|
| `init` | Create the engagement, bound to the SHA-256 of the signed consent document |
| `seed` | Add the principal's known selectors (`--email --phone --username --domain --name --address`, repeatable) |
| `run` | Work the queue best-first. `--llm` turns on the LLM passes; `--retry-failed`, `--max-tasks`, `--budget`, `--threshold` |
| `monitor --stale-days 7` | Re-check sources older than N days, then run; the report shows what is new and what disappeared |
| `report` | Risks and remediation, changes since last run, attributed findings with reasons and chains, review queue, coverage |
| `entities` / `review` / `queue` | List entities (ids, scores, reasons); the most decision-relevant unlabelled ones; the next queued tasks |
| `label REF --verdict confirmed\|rejected\|namesake\|unsure` | Analyst ground truth. Confirmed = the principal's (pivotable, third-party flag cleared); namesake = someone else (never expanded) |
| `merge SRC DST` | Two entities are the same thing; provenance moves to DST |
| `associates [--show]` | Third parties linked to the principal (spouse, child, colleague, ...), each with the selectors on file and the evidence for the relationship |
| `associate REF --name N --relationship R` | Attribute a third-party entity, and what was found through it, to a named associate |
| `tune DB...` | Refit resolver weights from analyst labels across engagements (accepted only if cross-validation improves) |
| `bench persona.json` | Run a canary persona end to end; report recall and namesake false positives |
| `health` | Run Maigret on random usernames; sites that "find" them are down-weighted |
| `verify` / `manifest --out` / `export --out` | Re-hash evidence; write a hash-chained evidence manifest; write nodes/edges CSV + JSON (Gephi, Maltego) |
| `seal` / `unseal` | Encrypt the DB and evidence into `<db>.sealed` and remove the plaintext; restore it |
| `status` / `close` / `purge --yes` | One-line state; refuse further collection; delete everything once retention has passed |

`REF` is an entity id, an id prefix (6+ characters, as printed by `entities`/`review`/the report) or `Type:value`.

Exit codes: `0` ok · `1` error · `3` the run finished but coverage is incomplete (failed, partial, budget-skipped
or queued tasks, or collectors that did not run). Treat `3` as "read the Coverage section before relying on this".

## How it decides (`engine.py`, `resolve.py`)
**Attribution.** Every entity gets `confidence` = P(it belongs to the principal), from evidence features combined
in log-odds: the chain prior (parent × hit), independent sources, independent trusted paths, something on it
linking back to a seed (a profile listing the principal's email), profile name match / mismatch, location
match, handle rarity, an identical avatar to an anchored account, Maigret fuzzy matches, sites known to
report false positives, and the LLM resolver and skeptic verdicts. Each score stores its per-feature
contributions; the report prints the strongest as **Why**. Analyst labels override (confirmed 0.99, rejected or
namesake 0.01). Seeds are 1.0.

**Pivots.** Never from entities deeper than `--max-depth`, third parties, or analyst-rejected/namesake ones.
Otherwise a collector runs if the entity is a seed or confirmed, or its confidence clears that collector's floor
(default `--threshold`; cheap read-only collectors such as page fetches use lower floors) and, for weak selector
types, two different collectors produced it, unless confidence ≥ `--strong-threshold`. Anything seen *only*
in scraped content (pages, search results, LLM reads) is marked unverified: passive fetchers may look at it,
but paid or active sources (brokers, registration probes, searches, username sweeps) wait for a second,
non-content source or an analyst `confirmed` label, so a planted page cannot steer the harness onto a third
party. Policy is re-checked when a queued task is about to run, and a task skipped by policy is revived if
the entity later qualifies. Priors are recomputed from parents' current scores, so rejecting or labelling a
parent a namesake pulls down everything found only through it (and marks it third-party). Spend is capped by `--budget` (all collectors and LLM calls), reserved
before each paid call.

**Order.** The queue is best-first: priority = confidence × collector value − depth − cost, so likely-the-
principal's leads on cheap, productive sources go first. The LLM planner can nudge priorities but not policy.

**Rounds (`--llm`).** Drain the queue → resolver adjudicates uncertain entities → skeptic challenges confident,
high-impact ones (doubtful ones are marked CONTESTED) → planner proposes search queries (each must contain a
seed or confirmed selector verbatim, enforced in code) → rescore → repeat (`--rounds`, default 3).

## Improvement loops (no training on personal data)
Engagement data never leaves its database, so `purge` really deletes it. What improves over time is stored
in `SHEPARD_OSINT_HOME` (default `~/.shepard-osint`) and contains only weights, site names and metrics:
- **Labels → `tune`.** Every `label` is ground truth. `tune` fits the resolver weights by logistic regression,
  regularised toward the current weights, and accepts them only if 5-fold cross-validated log-loss improves.
  Metrics reported: precision, recall, false-attribution (namesake) rate, Brier score, calibration error.
- **Canary personas → `bench`.** A persona file names a consenting test identity, its consent document, its
  seeds, the accounts it really has (`expected`) and known namesakes (`negatives`). `bench` runs it end to end,
  scores recall and namesake false positives, and with `--keep-db` produces a labelled DB for `tune`.
  ```json
  {"name": "Canary One", "consent": "canary1-consent.pdf", "seeds": {"username": ["canary_handle"]},
   "expected": [{"type": "Account", "value": "https://github.com/canary_handle"}],
   "negatives": [{"type": "Account", "value": "https://example.social/canary_handle"}]}
  ```
- **Site health → `health`.** Maigret on random never-registered usernames; sites that claim them are flagged
  and their future claims down-weighted. Run it weekly: site checks rot.

`history.jsonl` in the same folder records every tune/bench/health result for regression tracking.

## Safeguards
- **Consent gate:** `seed` and `run` refuse to collect if the consent document is missing or changed, the
  engagement is closed, or its retention date has passed. Consent is re-checked every 30 s during a run and
  before each LLM pass.
- **Third parties:** anything reached through a third-party hit is flagged and never pivoted. Third-party is
  sticky; only seeding or a `confirmed` label clears it. An email's domain is third-party by default. LLM-
  extracted findings the model says are about someone else are recorded as third-party.
- **Associates:** third parties are logged, not investigated. Each is grouped per person with a relationship
  type (spouse_partner, child, parent, sibling, relative, household, colleague, friend, other, unknown), the
  basis for it (collector, link, verbatim quote), and every selector already found through them, so the
  record is ready if that person later consents. The LLM extractor records a name and relationship only
  when the page states them (never from a shared surname); analysts can set or correct them with
  `associate`, and an analyst's setting is never overwritten by a collector.
- **No credential use:** breach data is metadata only; passwords are never fetched, stored or tried. No logins,
  no sock-puppet accounts, no face matching.
- **Open-web fetches** (pages, images): http(s) only, every hop must resolve to public IP addresses (no
  localhost, private ranges or cloud metadata), redirects re-checked hop by hop, size and content-type capped.
  Keyed APIs: https only, host allow-lists, no redirects.
- **Subprocess tools** (maigret, holehe, bbot, exiftool) run without a shell, with inputs validated and passed
  after `--`, and with every API key stripped from their environment. BBOT runs passive-only.
- **LLM:** off unless `--llm`. Scraped text is fenced and declared untrusted; outputs are schema-constrained;
  extracted findings are kept only if their quote appears verbatim on the page; the planner cannot add
  queries without a known selector or change pivot rules. LLM passes send page text and selectors to the
  Anthropic API: only enable them where the engagement permits that processing.
- **Untrusted content in reports:** rendered as inert code spans (no links, images or HTML).
- **One writer:** a `<db>.lock` file stops two runs driving one engagement. If a run crashed, delete it.
- **Data at rest:** the DB, `<db>_evidence/` and reports contain personal data. `seal` encrypts the engagement
  between sessions (AES-256-GCM with a passphrase if `cryptography` is installed, otherwise Windows DPAPI bound
  to your Windows account). Keep engagements on a BitLocker volume as well: deleting plaintext from an SSD does
  not guarantee it is unrecoverable.
- **Evidence integrity:** content-addressed, written atomically, verified on read; `manifest` writes a hash
  chain over every observation (HMAC-signed if `SHEPARD_OSINT_MANIFEST_KEY` is set); `verify` re-hashes all.

## Collectors (`shepard_osint/collectors/`)
| Name | Consumes → produces | Needs |
|---|---|---|
| `derive` | Email → Username (weak), Domain (third-party) | — |
| `crtsh` | Domain → subdomains | network |
| `wayback` | Domain → archived URLs (pages through CDX results; partial if more remain) | network |
| `bbot` | Domain → subdomains, emails (third-party), URLs, social links (passive only) | `pipx install bbot` |
| `hibp` | Email → breaches | `HIBP_API_KEY` |
| `holehe` | Email → services it is registered on | `pip install holehe` |
| `maigret` | Username → accounts, plus names/locations/links/avatars parsed from them | `pip install maigret` |
| `pdl` | Email/Phone → broker profile: names, emails, phones, addresses, employer, profiles | `PDL_API_KEY` |
| `twilio` | Phone → carrier, line type (mobile = SIM-swap risk), caller-ID name | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` |
| `search` | Name/Email/Username/Phone/planner Query → result URLs | `BRAVE_API_KEY` |
| `page` | URL/Account → page capture; emails, phones, profile links (regex, grounded) | network |
| `image` | Image URL → content hashes (identical avatars link accounts) | network (`Pillow` adds perceptual hashes) |
| `exif` | Image URL → GPS, camera serial, author | `exiftool` on PATH |
| `llm_extract` | URL/Account → names, addresses, employers, handles with verbatim quotes | `--llm`, `pip install anthropic` + credentials |

Costs per call are configurable: `BRAVE_COST_USD`, `PDL_COST_USD`, `TWILIO_COST_USD`. LLM models per role:
`OSINT_LLM_MODEL_EXTRACTOR` (default `claude-haiku-5-5`), `..._RESOLVER`, `..._SKEPTIC`, `..._PLANNER`
(default `claude-opus-5-5`).

To add one: subclass `Collector`; set `name`, `consumes`, `allowed_hosts` (keyed APIs) or use
`fetch_public` (open web), optional `cost_usd`, `value`, `min_confidence`, `requires_corroboration`; implement
`async run(etype, value)` returning `Result(hits, warnings, stats)`; register it in `collectors/__init__.py`.
Raise on failure and add a warning when results are truncated or inconclusive: never return an empty list
for "the source didn't answer properly". Return `stats["cost_usd"]` when the real cost differs from the estimate.

## Scheduling monitoring (Windows)
```powershell
schtasks /Create /SC WEEKLY /TN "osint-monitor-jdoe" /TR "python -m shepard_osint --db C:\engagements\jdoe.db monitor --stale-days 7"
```

## Tests
```powershell
python -m unittest discover -s tests -t .
```
