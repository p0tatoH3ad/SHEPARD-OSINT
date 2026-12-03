"""Find the external tools the collectors run (maigret, holehe, bbot, exiftool).

Order: an explicit override (SHEPARD_OSINT_MAIGRET=..., etc.), then the private environment `shepard setup`
made for it (~/.shepard-osint/venvs/<tool>), then PATH. Private environments are deliberately not on PATH:
an agent's shell cannot run the tool directly and skip the harness's scope, budget and evidence rules.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from .config import home


def venvs_dir() -> Path:
    return home() / "venvs"


def venv_bin(venv: Path, name: str) -> Path:
    if os.name == "nt":
        for cand in (venv / "Scripts" / f"{name}.exe", venv / "Scripts" / name):
            if cand.is_file():
                return cand
        return venv / "Scripts" / f"{name}.exe"
    return venv / "bin" / name


def resolve(name: str) -> str | None:
    """Absolute path of a tool, or None."""
    override = os.environ.get("SHEPARD_OSINT_" + name.upper().replace("-", "_"))
    if override and Path(override).is_file():
        return override
    private = venv_bin(venvs_dir() / name, name)
    if private.is_file():
        return str(private)
    return shutil.which(name)


def source(name: str) -> str | None:
    """Where resolve() found it: 'override', 'private', 'PATH' or None."""
    override = os.environ.get("SHEPARD_OSINT_" + name.upper().replace("-", "_"))
    if override and Path(override).is_file():
        return "override"
    if venv_bin(venvs_dir() / name, name).is_file():
        return "private"
    return "PATH" if shutil.which(name) else None
