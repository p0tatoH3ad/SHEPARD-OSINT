"""Best-effort owner-only permissions for engagement data.

On POSIX this sets 0700/0600. On Windows, chmod only toggles read-only, so
engagement folders should live on an encrypted volume (BitLocker) with an
ACL limited to the operator; see README.
"""
from __future__ import annotations

import os
from pathlib import Path


def restrict_dir(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o700)


def restrict_file(path: Path) -> None:
    if os.name == "posix" and path.exists():
        os.chmod(path, 0o600)
