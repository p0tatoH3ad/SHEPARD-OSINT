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

## Install
Windows (PowerShell):
```powershell
winget install astral-sh.uv
uv tool install git+https://github.com/p0tatoH3ad/SHEPARD-OSINT
```
macOS / Linux: install [uv](https://docs.astral.sh/uv/) with your package manager, then the same
`uv tool install ...`. uv brings its own Python, so you do not need to manage Python versions. Open a new terminal
afterwards; `shepard` then works from any folder. (`pipx install git+https://...` works too, with Python 3.11+.)

Working from a clone instead: `python -m shepard_osint <command>` from the repo folder (standard library only).

## First run
```powershell
shepard doctor     # what is ready, what is missing, and the exact command to fix each gap
shepard demo       # a fictional engagement: the live UI and the client PDF in two minutes, offline
shepard setup      # optional tools (Maigret, holehe, face engine, ExifTool); asks before each download
shepard keys set BRAVE_API_KEY   # optional API keys, hidden input, saved to the OS credential store
shepard new        # guided: consent document to sign, the principal's details, optional face matching
shepard start jdoe # live UI + Claude Code; type /investigate
shepard --db jdoe report --pdf   # the client report
```
Step by step, with what each screen means: [docs/QUICKSTART.md](docs/QUICKSTART.md).
Example output (fictional data): [docs/sample-exposure-assessment.pdf](docs/sample-exposure-assessment.pdf).

## What you need
| | Needed for | Set up with |
|---|---|---|
| Python 3.11+ (or uv) | everything | `winget install astral-sh.uv` |
| [Claude Code](https://code.claude.com/docs/en/setup) | `/investigate` (the AI investigator) | Anthropic's instructions |
| Microsoft Edge or Google Chrome | the PDF report | usually already installed |
| Maigret, holehe, ExifTool, face engine | more sources (optional) | `shepard setup` |
| Brave, HIBP, People Data Labs, Twilio keys | more sources (optional, paid) | `shepard keys set NAME` |

`shepard doctor` checks all of this. Missing optional pieces only reduce coverage, and the report says so.

## Costs
`--budget` (default $10) caps what the harness spends on paid data sources (Brave, People Data Labs, Twilio) and
on its own LLM calls in `run --llm`. The investigator's own Claude usage during `/investigate` is billed by your
Claude plan and is not part of that budget.

## Documentation
- [QUICKSTART](docs/QUICKSTART.md): first engagement, step by step
- [REFERENCE](docs/REFERENCE.md): the AI investigator and its tools, the client report, the live UI, every
  command, how scores are decided, face matching, sources, configuration, safeguards, learning, extending, tests
- [CONTRIBUTING](CONTRIBUTING.md) and [CHANGELOG](CHANGELOG.md)
