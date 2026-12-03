"""`shepard doctor`: one readiness checklist, with the exact command that fixes each gap.

Read-only and offline: it inspects what is installed and configured; it never downloads, installs, or prints
a secret. Exit 0 = ready, 3 = works with gaps (optional pieces missing), 1 = cannot run.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .config import API_KEYS, home, key_source

OK, WARN, MISS, FAIL, INFO = "ok", "warn", "missing", "FAIL", "info"
REQUIRED_DENY = ["Read(//**/*.db)", "Edit(//**/*.db)", "Bash(sqlite3 *)", "Bash(*-m shepard_osint*)",
                 "Bash(shepard *)", "PowerShell(shepard *)"]


def _version(cmd: list[str]) -> str | None:
    try:
        r = subprocess.run([*cmd, "--version"], capture_output=True, text=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0][:60] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


def checks() -> list[dict]:
    from . import __version__
    from .briefing import find_browser
    from .collectors import ALL, LLM_COLLECTORS
    from .paths import engagements_root, lock_info
    from .start import agent_assets, find_claude
    from .tools import resolve, source
    out = []

    def add(area, item, state, detail="", fix=""):
        out.append({"area": area, "item": item, "status": state, "detail": detail, "fix": fix})

    v = sys.version_info
    add("core", "Python", OK if v >= (3, 11) else FAIL, f"{v.major}.{v.minor}.{v.micro} ({sys.executable})",
        "" if v >= (3, 11) else "install Python 3.11 or newer")
    add("core", "SHEPARD-OSINT", OK, __version__)
    try:
        home().mkdir(parents=True, exist_ok=True)
        add("core", "settings folder", OK, str(home()))
    except OSError as e:
        add("core", "settings folder", FAIL, f"{home()}: {e}", "set SHEPARD_OSINT_HOME to a writable folder")
    root = engagements_root()
    add("core", "engagements folder", OK if root.is_dir() else INFO, str(root),
        "" if root.is_dir() else "created by `shepard new`")

    claude = find_claude()
    add("agent", "Claude Code", OK if claude else MISS, _version([claude]) if claude else "needed for /investigate",
        "" if claude else "install: https://code.claude.com/docs/en/setup")
    try:
        assets = agent_assets()
        deny = json.loads((assets / "settings.json").read_text(encoding="utf-8")).get("permissions", {}).get("deny", [])
        gaps = [d for d in REQUIRED_DENY if d not in deny]
        add("agent", "agent rules", OK if not gaps else WARN, f"{len(deny)} deny rules in {assets}",
            f"missing deny rules: {', '.join(gaps)}" if gaps else "")
    except (RuntimeError, OSError, ValueError) as e:
        add("agent", "agent rules", FAIL, str(e), "reinstall SHEPARD-OSINT")

    for name, cls in ALL.items():
        if name in LLM_COLLECTORS:
            continue
        ok, why = cls().available()
        tool = {"maigret": "maigret", "holehe": "holehe", "bbot": "bbot", "exif": "exiftool"}.get(name)
        detail = f"{source(tool)}: {resolve(tool)}" if ok and tool else (why if not ok else "")
        fix = ""
        if not ok:
            fix = {"maigret": "shepard setup maigret", "holehe": "shepard setup holehe",
                   "exif": "shepard setup exiftool", "bbot": "Linux/macOS: pipx install bbot"}.get(name) \
                or ("shepard keys set " + why.split()[0] if "_KEY" in why or "TWILIO" in why else "")
        add("sources", name, OK if ok else MISS, detail, fix)

    from . import faces
    py = faces.find_python()
    models = faces.model_paths()
    add("faces", "face engine", OK if py and models else MISS,
        "ready (still needs biometric consent per engagement)" if py and models
        else ("models missing" if py else "no OpenCV Python"),
        "" if py and models else "shepard setup faces")
    browser = find_browser()
    add("reports", "PDF renderer", OK if browser else MISS, browser or "Edge or Chrome not found",
        "" if browser else "install Microsoft Edge or Google Chrome, or set SHEPARD_OSINT_BROWSER")

    for k in API_KEYS:
        src = key_source(k)
        if src is None:
            add("keys", k, INFO, "not set", f"shepard keys set {k}")
        elif src == "credential store":
            add("keys", k, OK, src)
        else:
            add("keys", k, WARN, f"{src}: every program you start can read it",
                "shepard keys migrate" if src == "registry (setx)" else f"shepard keys set {k}, then remove it from the environment")

    if root.is_dir():
        for lock in root.glob("*/*.db.lock"):
            db = Path(str(lock)[:-5])
            info = lock_info(db)
            if info and info["same_host"] and not info["alive"]:
                add("engagements", db.stem, WARN, f"stale lock from process {info['pid']}", f"shepard unlock {db.stem}")
    return out


def run(as_json: bool = False) -> int:
    rows = checks()
    if as_json:
        print(json.dumps(rows, indent=2))
    else:
        mark = {OK: "[ ok ]", WARN: "[warn]", MISS: "[ -- ]", FAIL: "[FAIL]", INFO: "[info]"}
        area = None
        for r in rows:
            if r["area"] != area:
                area = r["area"]
                print(f"\n{area.upper()}")
            print(f"  {mark[r['status']]} {r['item']:<22} {r['detail']}")
            if r["fix"]:
                print(f"         {'':<22} -> {r['fix']}")
        print("\n[ -- ] = optional and not set up; the harness works without it, with less coverage.")
    if any(r["status"] == FAIL for r in rows):
        return 1
    return 3 if any(r["status"] in (WARN, MISS) for r in rows) else 0
