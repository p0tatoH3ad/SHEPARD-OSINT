"""API keys in the operating system's credential store, not in environment variables or chat.

Windows: Credential Manager (generic credentials named `shepard-osint:<NAME>`), via ctypes, so a plain clone
needs no extra package. macOS / Linux: the `keyring` package (Keychain / Secret Service) when installed.

Keys are read only by processes that run collectors (the MCP server, `run`, `monitor`, `bench`, `health`),
never put into the agent's environment. Any process running as the same user can read this store, just as it
can read environment variables: it keeps keys out of shells, history and chat, it is not a boundary against
code running as you.
"""
from __future__ import annotations

import os

PREFIX = "shepard-osint:"


def backend() -> str | None:
    if os.environ.get("SHEPARD_OSINT_NO_REGISTRY"):  # tests: never touch the operator's real keys
        return None
    if os.name == "nt":
        return "Windows Credential Manager"
    try:
        import keyring  # noqa: F401
        return "keyring"
    except ImportError:
        return None


# ---- Windows Credential Manager -----------------------------------------------------------------------
def _win():
    import ctypes
    from ctypes import wintypes

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
                    ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
                    ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIAL))]
    adv.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIAL), wintypes.DWORD]
    adv.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    adv.CredFree.argtypes = [ctypes.c_void_p]
    return ctypes, adv, CREDENTIAL


def _win_get(name: str) -> str | None:
    ctypes, adv, CREDENTIAL = _win()
    p = ctypes.POINTER(CREDENTIAL)()
    if not adv.CredReadW(PREFIX + name, 1, 0, ctypes.byref(p)):  # CRED_TYPE_GENERIC
        return None
    try:
        c = p.contents
        raw = ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize)
        return raw.decode("utf-16-le") if raw else None
    finally:
        adv.CredFree(p)


def _win_set(name: str, value: str) -> None:
    ctypes, adv, CREDENTIAL = _win()
    blob = value.encode("utf-16-le")
    buf = (ctypes.c_byte * len(blob)).from_buffer_copy(blob)
    c = CREDENTIAL()
    c.Type, c.TargetName, c.Persist = 1, PREFIX + name, 2  # GENERIC, LOCAL_MACHINE (this user, this machine)
    c.CredentialBlobSize, c.CredentialBlob = len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))
    c.UserName = "shepard-osint"
    if not adv.CredWriteW(ctypes.byref(c), 0):
        raise OSError(f"could not save {name} to Windows Credential Manager (error {ctypes.get_last_error()})")


def _win_delete(name: str) -> bool:
    _, adv, _ = _win()
    return bool(adv.CredDeleteW(PREFIX + name, 1, 0))


# ---- public ----------------------------------------------------------------------------------------------
def get(name: str) -> str | None:
    b = backend()
    if b is None:
        return None
    try:
        if b == "keyring":
            import keyring
            return keyring.get_password("shepard-osint", name)
        return _win_get(name)
    except Exception:
        return None


def set(name: str, value: str) -> None:  # noqa: A001 (mirrors get/delete)
    b = backend()
    if b is None:
        raise RuntimeError("no credential store available: on macOS/Linux `pip install keyring`")
    if b == "keyring":
        import keyring
        keyring.set_password("shepard-osint", name, value)
    else:
        _win_set(name, value)


def delete(name: str) -> bool:
    b = backend()
    if b is None:
        return False
    if b == "keyring":
        import keyring
        try:
            keyring.delete_password("shepard-osint", name)
            return True
        except Exception:
            return False
    return _win_delete(name)
