"""Where engagements live, how a name becomes a database path, and engagement-lock checks.

`shepard ... jdoe` means the engagement `jdoe` in the engagements folder (SHEPARD_OSINT_ENGAGEMENTS, default
~/shepard-engagements): <root>/jdoe/jdoe.db. A full path still works everywhere.
"""
from __future__ import annotations

import os
import re
import socket
import sys
from pathlib import Path

_PLACEHOLDER = re.compile(r"[<>]|path[\\/]+to[\\/]", re.I)
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def engagements_root() -> Path:
    return Path(os.environ.get("SHEPARD_OSINT_ENGAGEMENTS") or Path.home() / "shepard-engagements")


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:40] or "engagement"


def resolve_engagement(ref: str | Path) -> Path:
    """An engagement name (`jdoe`) or a path to its database."""
    ref = str(ref).strip().strip('"')
    if not ref or _PLACEHOLDER.search(ref):
        raise ValueError(f"'{ref}' looks like a placeholder from the docs: use your engagement's name or real path")
    p = Path(ref).expanduser()
    if p.suffix.lower() == ".db" or p.exists() or os.sep in ref or (os.altsep and os.altsep in ref):
        return p.resolve() if p.exists() else p
    if not _NAME.match(ref):
        raise ValueError(f"not an engagement name or path: {ref}")
    return engagements_root() / ref / f"{ref}.db"


def lock_path(db: Path) -> Path:
    return Path(str(db) + ".lock")


def lock_text() -> str:
    return f"{os.getpid()}\n{socket.gethostname()}\n"


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ctypes.get_last_error() == 5  # access denied: it exists, owned by someone else
        try:
            code = wintypes.DWORD()
            ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def lock_info(db: Path) -> dict | None:
    """None if unlocked; otherwise who holds the lock and whether that process still runs."""
    lp = lock_path(db)
    try:
        lines = lp.read_text(encoding="utf-8", errors="replace").split()
    except FileNotFoundError:
        return None
    pid = int(lines[0]) if lines and lines[0].isdigit() else 0
    host = lines[1] if len(lines) > 1 else None
    same_host = host in (None, socket.gethostname())
    return {"path": lp, "pid": pid, "host": host, "same_host": same_host,
            "alive": pid_alive(pid) if same_host else None}


def clear_stale_lock(db: Path) -> bool:
    """Remove the lock only if its process provably no longer runs on this machine."""
    info = lock_info(db)
    if info is None:
        return False
    if not info["same_host"]:
        raise RuntimeError(f"the lock was taken on another machine ({info['host']}); remove it there")
    if info["alive"]:
        raise RuntimeError(f"process {info['pid']} still holds the engagement; stop that session first")
    info["path"].unlink(missing_ok=True)
    return True


_AGENT_MARKERS = ("CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT")


def in_agent_shell() -> bool:
    """Best-effort: a command run from an AI agent's shell tool (Claude Code sets these variables, and its
    tool shells have no interactive terminal). A tripwire behind the deny rules, not a security boundary."""
    try:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    except (ValueError, OSError):
        interactive = False
    return any(os.environ.get(m) for m in _AGENT_MARKERS) and not interactive
