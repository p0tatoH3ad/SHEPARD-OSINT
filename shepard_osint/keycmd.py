"""`shepard keys`: store API keys in the OS credential store with hidden input; show only whether each is set."""
from __future__ import annotations

import getpass
import os

from . import keystore
from .config import API_KEYS, _registry_value, key_source

HELP = {"BRAVE_API_KEY": "web search (brave.com/search/api)", "HIBP_API_KEY": "breach exposure (haveibeenpwned.com/API/Key)",
        "PDL_API_KEY": "data-broker profile (peopledatalabs.com)", "TWILIO_ACCOUNT_SID": "phone lookup (twilio.com)",
        "TWILIO_AUTH_TOKEN": "phone lookup (twilio.com)", "ANTHROPIC_API_KEY": "harness LLM passes, `run --llm` only",
        "SHEPARD_OSINT_MANIFEST_KEY": "HMAC-signs evidence manifests (any long random string)"}


def _check(name: str) -> str:
    name = name.strip().upper()
    if name not in API_KEYS:
        raise ValueError(f"unknown key {name}; one of: {', '.join(API_KEYS)}")
    return name


def set_key(name: str) -> None:
    name = _check(name)
    value = getpass.getpass(f"{name} ({HELP.get(name, '')}), input hidden: ").strip()
    if not value:
        print("  nothing entered; unchanged")
        return
    keystore.set(name, value)
    print(f"  {name} saved to {keystore.backend()}. Never paste keys into chat or a terminal command.")


def interactive_set() -> None:
    for name in API_KEYS:
        if name == "SHEPARD_OSINT_MANIFEST_KEY" or key_source(name):
            continue
        ans = input(f"Set {name} ({HELP[name]})? [y/N] ").strip().lower()
        if ans in ("y", "yes"):
            set_key(name)


def list_keys() -> None:
    print(f"Credential store: {keystore.backend() or 'none (install `keyring` on macOS/Linux)'}")
    for name in API_KEYS:
        src = key_source(name)
        note = ""
        if src in ("environment", "registry (setx)"):
            note = "  <- readable by every program you start; `shepard keys migrate`"
        print(f"  {name:<28} {src or 'not set':<18} {HELP.get(name, '')}{note}")


def remove(name: str) -> None:
    name = _check(name)
    print(f"  {name}: {'removed' if keystore.delete(name) else 'was not in the credential store'}")


def migrate() -> None:
    """Copy keys saved with setx (Windows user registry) into the credential store, then offer to delete them."""
    if os.name != "nt":
        print("Nothing to migrate: setx is Windows-only.")
        return
    import winreg
    moved = []
    for name in API_KEYS:
        value = _registry_value(name)
        if value and not keystore.get(name):
            keystore.set(name, value)
            moved.append(name)
    print(f"Copied to the credential store: {', '.join(moved) or 'nothing new'}")
    leftover = [n for n in API_KEYS if _registry_value(n)]
    if leftover and input(f"Delete {', '.join(leftover)} from the user environment (setx) now? [y/N] ").strip().lower() in ("y", "yes"):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
            for n in leftover:
                try:
                    winreg.DeleteValue(k, n)
                except OSError:
                    pass
        print("Removed. Open new terminals so they stop inheriting the old values.")
