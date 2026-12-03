"""`shepard setup`: install the optional tools, asking before each one.

Python tools (maigret, holehe, the OpenCV face engine) each get a private virtual environment under
~/.shepard-osint/venvs/<tool>, installed from a hash-locked requirements file shipped with the harness
(shepard_osint/locks/*.txt): pip refuses any file whose SHA-256 is not in the lock. They are not put on PATH
(see tools.py). Binary tools (exiftool) go through the OS package manager, again only after asking.
Nothing is installed during an investigation: a missing tool is simply reported as a coverage gap.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .tools import venv_bin, venvs_dir

LOCKS = Path(__file__).with_name("locks")
PY_VERSION = "3.12"  # the tools' newest Python with wheels for every dependency
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)

COMPONENTS = {
    "maigret": {"kind": "venv", "lock": "maigret-py312.txt", "bin": "maigret",
                "what": "username search across ~3,000 sites"},
    "holehe": {"kind": "venv", "lock": "holehe-py312.txt", "bin": "holehe",
               "what": "which sites an email address is registered on"},
    "faces": {"kind": "venv", "lock": "faces-py312.txt", "bin": "python",
              "what": "OpenCV face engine + two verified models (~39 MB), for consented face matching"},
    "exiftool": {"kind": "system", "what": "photo metadata (GPS, camera serial)",
                 "winget": "OliverBetz.ExifTool", "brew": "exiftool", "apt": "libimage-exiftool-perl"},
}


def _ask(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        print(f"{prompt} [y/N] y (pre-approved on the command line)")
        return True
    try:
        return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _lock_summary(lock: Path) -> tuple[list[str], str]:
    pins = [ln.split(" ")[0] for ln in lock.read_text(encoding="utf-8").splitlines()
            if ln and not ln.startswith((" ", "#", "-"))]
    return pins, hashlib.sha256(lock.read_bytes()).hexdigest()[:16]


def uv_command() -> list[str] | None:
    if shutil.which("uv"):
        return ["uv"]
    for py in ([sys.executable], ["py", "-3.12"] if os.name == "nt" else ["python3.12"]):
        try:
            if subprocess.run([*py, "-m", "uv", "--version"], capture_output=True, timeout=30,
                              creationflags=NOWIN).returncode == 0:
                return [*py, "-m", "uv"]
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def base_python() -> list[str] | None:
    """An interpreter to create the private environments with (3.11-3.13), when uv is not available."""
    cands = [["py", f"-{PY_VERSION}"], ["py", "-3.13"], ["py", "-3.11"]] if os.name == "nt" else \
        [["python3.12"], ["python3.13"], ["python3.11"]]
    if (3, 11) <= sys.version_info[:2] <= (3, 13):
        cands.insert(0, [sys.executable])
    for c in cands:
        try:
            if subprocess.run([*c, "-c", "import sys; assert (3,11) <= sys.version_info[:2] <= (3,13)"],
                              capture_output=True, timeout=30, creationflags=NOWIN).returncode == 0:
                return c
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def status(name: str) -> str:
    c = COMPONENTS[name]
    if c["kind"] == "venv":
        ok = venv_bin(venvs_dir() / name, c["bin"]).is_file()
        if name == "faces":
            from .faces import model_paths
            ok = ok and model_paths() is not None
        return "installed" if ok else "missing"
    from .tools import resolve
    return "installed" if resolve(name) else "missing"


def install_venv(name: str, assume_yes: bool) -> bool:
    c = COMPONENTS[name]
    lock = LOCKS / c["lock"]
    pins, lock_hash = _lock_summary(lock)
    target = venvs_dir() / name
    print(f"\n{name}: {c['what']}")
    print(f"  Installs {len(pins)} packages from PyPI into a private environment: {target}")
    print(f"  Pinned by hash in {lock.name} (sha256 {lock_hash}...): {', '.join(pins[:6])}"
          f"{' ...' if len(pins) > 6 else ''}")
    if name == "faces":
        print("  Then downloads the YuNet and SFace models from a pinned OpenCV Zoo commit, verified by SHA-256.")
    if not _ask(f"  Install {name}?", assume_yes):
        print("  skipped")
        return False
    uv = uv_command()
    if target.exists():
        shutil.rmtree(target)
    if uv:
        run = [*uv, "--no-config", "venv", "--python", PY_VERSION, str(target)]
    else:
        py = base_python()
        if not py:
            print("  No Python 3.11-3.13 found. Install one (Windows: `winget install Python.Python.3.12`) "
                  "or install uv (`winget install astral-sh.uv`), then run setup again.")
            return False
        run = [*py, "-m", "venv", str(target)]
    if subprocess.run(run, creationflags=NOWIN).returncode != 0:
        print("  could not create the environment")
        return False
    vpy = venv_bin(target, "python")
    if uv:
        inst = [*uv, "--no-config", "pip", "install", "--python", str(vpy), "--require-hashes", "-r", str(lock)]
    else:
        inst = [str(vpy), "-m", "pip", "install", "--disable-pip-version-check", "--isolated",
                "--require-hashes", "--prefer-binary", "-r", str(lock)]
    if subprocess.run(inst, creationflags=NOWIN).returncode != 0:
        print(f"  {name}: install failed; nothing else was changed")
        shutil.rmtree(target, ignore_errors=True)
        return False
    if name == "faces":
        from .faces import setup_models
        for line in setup_models():
            print(f"  {line}")
    print(f"  {name}: installed")
    return True


def install_system(name: str, assume_yes: bool) -> bool:
    c = COMPONENTS[name]
    print(f"\n{name}: {c['what']}")
    if os.name == "nt" and shutil.which("winget"):
        cmd = ["winget", "install", "--id", c["winget"], "-e", "--source", "winget"]
    elif sys.platform == "darwin" and shutil.which("brew"):
        cmd = ["brew", "install", c["brew"]]
    else:
        print(f"  Install it with your package manager, e.g. `sudo apt install {c['apt']}`, then run doctor.")
        return False
    print(f"  Runs: {' '.join(cmd)}")
    if not _ask(f"  Install {name}?", assume_yes):
        print("  skipped")
        return False
    ok = subprocess.run(cmd).returncode == 0
    print(f"  {name}: {'installed (open a new terminal so PATH updates)' if ok else 'install failed'}")
    return ok


def setup(names: list[str] | None, assume_yes: bool = False) -> int:
    wanted = names or [n for n in COMPONENTS if status(n) == "missing"]
    unknown = [n for n in wanted if n not in COMPONENTS]
    if unknown:
        raise ValueError(f"unknown component(s): {', '.join(unknown)}; choose from {', '.join(COMPONENTS)}")
    if not wanted:
        print("All optional tools are installed. `shepard doctor` shows the full picture.")
        return 0
    print("SHEPARD-OSINT setup: optional tools. Each one asks before anything is downloaded.")
    if assume_yes and not names:
        raise ValueError("--yes only pre-approves components you name, e.g. `shepard setup maigret faces --yes`")
    done = 0
    for n in wanted:
        fn = install_venv if COMPONENTS[n]["kind"] == "venv" else install_system
        done += bool(fn(n, assume_yes and bool(names)))
    print("\nClaude Code (needed for /investigate) is installed separately, following Anthropic's instructions: "
          "https://code.claude.com/docs/en/setup")
    print(f"\n{done} of {len(wanted)} installed. Run `shepard doctor` to check everything.")
    return 0
