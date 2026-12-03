# Contributing

## Development setup
```powershell
git clone https://github.com/p0tatoH3ad/SHEPARD-OSINT
cd SHEPARD-OSINT
python -m unittest discover -s tests -t .
```
The core is standard library only (Python 3.11+), so tests need nothing installed. Run commands from a clone with
`python -m shepard_osint <command>`, or install your working copy as a tool: `uv tool install --editable .`.

## Ground rules
- **Consent and scope are code, not prompts.** Changes must keep: the consent gate, third parties never
  investigated, analyst labels only from the analyst, budget caps, and the `.claude/settings.json` deny rules
  (agents never touch engagement files or the CLI directly). If a change adds a new way to run the harness,
  add matching deny rules and test them.
- **Nothing installs during an investigation.** New optional tools go through `shepard setup` with a
  hash-locked requirements file in `shepard_osint/locks/` and a private environment.
- **No real people in fixtures, tests, demos or screenshots.** Use fictional names, `.example` domains, and mock
  pages.
- **Untrusted content stays inert**: scraped text is escaped in the UI and the reports, never executed.
- Add or update tests with every change; keep the suite offline.

## Regenerating tool locks
```powershell
uv pip compile --universal --python-version 3.12 --generate-hashes <requirements.in> -o shepard_osint/locks/<tool>-py312.txt
```

## Using Claude Code on this repo
The project's deny rules apply to you too: Claude cannot run the `shepard` CLI or open engagement files here.
Run CLI steps yourself in your own terminal.

## Pull requests
Describe the change, how you tested it, and any effect on the safeguards above.
