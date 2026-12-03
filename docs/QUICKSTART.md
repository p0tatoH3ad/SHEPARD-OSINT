# Quickstart: your first engagement

About 15 minutes to set up; a real assessment then takes an afternoon. Commands are for Windows PowerShell;
macOS and Linux are the same apart from installing uv.

> **Authorized use only.** Assess only a person who has asked for it and signed a consent document. The
> harness refuses to collect without one, and never investigates anyone else.

## 1. Install (2 minutes)
```powershell
winget install astral-sh.uv
```
```powershell
uv tool install git+https://github.com/p0tatoH3ad/SHEPARD-OSINT
```
Open a **new** terminal (so it sees the `shepard` command). uv fetches its own Python; nothing else is needed yet.

## 2. Check your machine (1 minute)
```powershell
shepard doctor
```
Every line is `ok`, `warn`, `--` (optional, not set up) or `FAIL`, with the command that fixes it underneath.
Optional items only reduce coverage. You need Claude Code for the AI investigator; install it from
[Anthropic's instructions](https://code.claude.com/docs/en/setup) if doctor says it is missing.

## 3. See it working, with fictional data (2 minutes)
```powershell
shepard demo
```
Builds a made-up engagement ("Alex Morgan Rivera"), writes its client PDF, and opens the live UI: the principal
in the centre, one group per source, logos on every tile. Try **Low-confidence hits**, click a tile, and press
**✓ Confirm** or **✗ False positive**. Nothing leaves your machine. Press Ctrl+C in the terminal when done.

## 4. Optional: more sources (5 minutes)
```powershell
shepard setup
```
Offers Maigret (usernames on ~3,000 sites), holehe (where an email is registered), the face engine and ExifTool,
one at a time, showing what will be downloaded before asking. Python tools go into private, hash-locked
environments under `~/.shepard-osint/venvs`.

API keys (all optional, all paid services):
```powershell
shepard keys set BRAVE_API_KEY
```
Input is hidden and saved to Windows Credential Manager. Repeat for `HIBP_API_KEY`, `PDL_API_KEY`,
`TWILIO_ACCOUNT_SID` and `TWILIO_AUTH_TOKEN` if you have them. `shepard keys list` shows which are set. **Never
paste a key into a chat or a command line.**

## 5. Create the engagement (3 minutes)
```powershell
shepard new
```
The wizard asks for the principal's name and a short engagement name, then writes a consent document for them
to sign (`consent-<name>-TO-SIGN.md` in `~/shepard-engagements/<name>/`). Have it signed (print and scan, or sign
as a PDF) and give the wizard the signed file: the engagement is bound to it, so do not edit it afterwards.

Then the principal's details: **give at least one email, username or phone number.** With only a name, most
results belong to other people with the same name. Face matching is a separate question with its own consent;
the default is no.

## 6. Investigate
```powershell
shepard start <name>
```
The live UI opens in its own window (close that window to stop it). Claude Code starts; the first time:
1. **Sign in**: a browser page opens; approve it, and paste the code it shows back into the terminal.
2. **Trust the folder**: yes (it is SHEPARD's workspace, `~/.shepard-osint/workspace`).
3. Type **`/investigate`**.
4. Approve prompts as they come: manual mode asks before sensitive steps such as data-broker pages.

## 7. Review and report
In the UI, confirm what is the principal's and flag false positives (the **Review** tab lists the most useful
items first). Then:
```powershell
shepard --db <name> report --pdf
```
writes `<name>-report.pdf` beside the engagement. Finished? `shepard --db <name> seal` encrypts it;
`shepard --db <name> purge --yes` deletes it.

## If something goes wrong
| Problem | Fix |
|---|---|
| `shepard` is not recognized | open a new terminal after installing |
| "a session already holds this engagement" after a crash | `shepard unlock <name>` |
| A source says "not installed" or "key not set" | `shepard doctor` shows the fix |
| Sites like LinkedIn fail or show a block page | they block automated access; the report lists them as coverage gaps |
| "consent document changed" | the signed file was edited; restore it or start a new engagement |
