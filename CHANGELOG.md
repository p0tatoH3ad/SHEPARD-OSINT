# Changelog

## 0.5.0
- Installable package with a `shepard` command (`uv tool install` / `pipx`); runs from a clone as before.
- `shepard doctor`: readiness checklist with fix commands.
- `shepard demo`: fictional, offline engagement to explore the UI and the client PDF.
- `shepard setup`: optional tools in private, hash-locked environments, asking before each download.
- `shepard keys`: API keys in the OS credential store (hidden input), `migrate` from `setx`.
- `shepard new`: guided engagement creation with consent templates and seed guidance.
- `shepard start`: live UI in its own window + Claude Code in a generated workspace; `scripts/investigate.ps1`
  now calls it. `shepard unlock` clears locks left by crashed sessions.
- Engagement names (`--db jdoe`) wherever a database path was needed.
- Deny rules cover every way to run the CLI (`shepard`, `uvx`, `uv run`, `-m shepard_osint` with any Python).
- One budget default ($10) everywhere.
- README split: short front page, `docs/QUICKSTART.md`, `docs/REFERENCE.md`.

## 0.4.0
- Consent-gated face matching against the principal (separate biometric consent), with the security review fixes.
- Live UI v2: source map, platform logos, low-confidence and flagged toggles, one-click training and retraining.
- Client PDF report with page screenshots.
