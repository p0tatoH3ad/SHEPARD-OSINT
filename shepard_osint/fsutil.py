"""Owner-only permissions for engagement data.

POSIX: 0700 directories, 0600 files. Windows: chmod only toggles read-only, so the ACL is replaced
with full control for the current user alone (inheritance removed) using icacls. Best effort: a
failure is logged, never fatal. Keep engagements on an encrypted volume (BitLocker) as well.
"""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)


def _windows_owner_only(path: Path, directory: bool) -> None:
    user = os.environ.get("USERNAME")
    if not user:
        return
    domain = os.environ.get("USERDOMAIN")
    who = f"{domain}\\{user}" if domain else user
    grant = f"{who}:(OI)(CI)F" if directory else f"{who}:F"
    try:
        r = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant],
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode != 0:
            log.warning("could not restrict permissions on %s: %s", path, (r.stderr or r.stdout).strip()[:200])
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("could not restrict permissions on %s: %s", path, e)


def restrict_dir(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o700)
    elif os.name == "nt" and path.is_dir():
        _windows_owner_only(path, True)


def restrict_file(path: Path) -> None:
    if not path.exists():
        return
    if os.name == "posix":
        os.chmod(path, 0o600)
    elif os.name == "nt":
        _windows_owner_only(path, False)
