"""`shepard start <engagement>`: the live UI in its own window, then Claude Code ready for /investigate.

Claude Code runs in a generated workspace (~/.shepard-osint/workspace), not in the repo or the engagement
folder. It holds the investigator skill, the subagents, the deny rules (`.claude/settings.json`) and an
`.mcp.json` that starts this same Python's harness, so it works the same from a clone or an installed tool.
API keys are removed from Claude Code's environment; the MCP server reads them from the credential store.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .config import API_KEYS, home
from .paths import clear_stale_lock, lock_info

PKG = Path(__file__).resolve().parent


def agent_assets() -> Path:
    """The .claude folder: the repo's own when running from a clone, the packaged copy when installed."""
    for cand in (PKG.parent / ".claude", PKG / "_assets" / "claude"):
        if (cand / "settings.json").is_file() and (cand / "skills").is_dir():
            return cand
    raise RuntimeError("agent files (.claude) not found: reinstall SHEPARD-OSINT")


def workspace_dir() -> Path:
    return home() / "workspace"


def build_workspace(budget: float) -> Path:
    ws = workspace_dir()
    src = agent_assets()
    dst = ws / ".claude"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("settings.local.json", "__pycache__"))
    settings = json.loads((dst / "settings.json").read_text(encoding="utf-8"))
    settings["enabledMcpjsonServers"] = ["osint"]  # this workspace's own harness server only
    (dst / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")
    mcp = {"mcpServers": {"osint": {
        "command": sys.executable,
        "args": ["-m", "shepard_osint", "mcp", "--budget", f"{budget:g}"],
        "env": {"OSINT_ENGAGEMENT_DB": "${OSINT_ENGAGEMENT_DB}", "PYTHONPATH": str(PKG.parent)},
    }}}
    (ws / ".mcp.json").write_text(json.dumps(mcp, indent=2), encoding="utf-8")
    return ws


def find_claude() -> str | None:
    found = shutil.which("claude")
    if found:
        return found
    for cand in (Path.home() / ".local" / "bin" / "claude.exe", Path.home() / ".local" / "bin" / "claude"):
        if cand.is_file():
            return str(cand)
    return None


def _fresh_path() -> str:
    """Windows terminals keep the PATH they started with; pick up tools installed since."""
    if os.name != "nt":
        return os.environ.get("PATH", "")
    import winreg
    parts = []
    for hive, key in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                      (winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(hive, key) as k:
                parts.append(os.path.expandvars(winreg.QueryValueEx(k, "Path")[0]))
        except OSError:
            pass
    parts.append(os.environ.get("PATH", ""))
    return os.pathsep.join(p for p in parts if p)


def start_ui(db: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(PKG.parent))
    cmd = [sys.executable, "-m", "shepard_osint", "--db", str(db), "ui"]
    if os.name == "nt":
        subprocess.Popen(cmd, env=env, creationflags=subprocess.CREATE_NEW_CONSOLE)
        print("Live UI: opening in your browser; its window shows the address. Close that window to stop it.")
        return
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                            start_new_session=True)
    first = proc.stdout.readline().strip() if proc.stdout else ""
    print(first or "Live UI started.")


def start(db: Path, budget: float = 10.0, permission_mode: str = "manual", ui: bool = True) -> int:
    if not db.is_file():
        raise FileNotFoundError(f"No engagement at {db}. Create one with `shepard new`.")
    info = lock_info(db)
    if info:
        if info["alive"] or not info["same_host"]:
            raise RuntimeError(f"a session already holds this engagement (process {info['pid']} on "
                               f"{info['host'] or 'this machine'}); finish or close it first")
        print(f"A previous session ended without releasing its lock (process {info['pid']} is gone).")
        if input("Remove the stale lock and continue? [Y/n] ").strip().lower() in ("", "y", "yes"):
            clear_stale_lock(db)
        else:
            return 1
    claude = find_claude()
    if not claude:
        print("Claude Code is not installed. Install it following https://code.claude.com/docs/en/setup, "
              "open a new terminal, and run this again. (`shepard doctor` checks everything.)")
        return 1
    ws = build_workspace(budget)
    if ui:
        start_ui(db)
    env = dict(os.environ)
    for k in API_KEYS:  # keys stay out of the agent's environment; the harness reads them itself
        env.pop(k, None)
    env.update(PATH=_fresh_path(), OSINT_ENGAGEMENT_DB=str(db), OSINT_BUDGET_USD=f"{budget:g}")
    print(f"Engagement: {db}\nBudget:     ${budget:g} on paid data sources (Claude usage is billed by your plan)\n"
          f"Permissions: {permission_mode} (sensitive steps ask you first)\n"
          "First run: sign in, trust the folder, approve the `osint` server. Then type /investigate.")
    code = subprocess.call([claude, "--permission-mode", permission_mode], cwd=ws, env=env)
    print(f"\nSession ended. Client PDF: `shepard --db {db.stem} report --pdf`")
    return code
