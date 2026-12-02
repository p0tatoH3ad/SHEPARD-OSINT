"""Encryption at rest between sessions: seal an engagement (DB + evidence) into one file.

SQLite cannot be encrypted in place without SQLCipher, so a closed-for-now
engagement is packed and encrypted as `<db>.sealed`, and the plaintext removed.
`unseal` restores it for the next session.

Backends:
  aesgcm  AES-256-GCM, key from a passphrase (SHEPARD_OSINT_PASSPHRASE or prompt)
          via scrypt. Needs the `cryptography` package. Portable.
  dpapi   Windows Data Protection API: bound to the current Windows user account,
          no passphrase. Stdlib only (ctypes). Not portable across machines/users.

Deleting plaintext on an SSD does not guarantee the old blocks are unrecoverable;
full-disk encryption (BitLocker) remains the baseline. Sealing protects copies,
backups and anyone with file access but not your Windows login or passphrase.
"""
from __future__ import annotations

import ctypes
import getpass
import hashlib
import io
import json
import os
import secrets
import shutil
import tempfile
import zipfile
from pathlib import Path

MAGIC = b"OSINTSEAL1\n"
_SESSION: dict[str, str] = {}


def report_path(db: Path) -> Path:
    """Where the MCP `report` tool writes the engagement report (beside the database)."""
    return db.with_name(db.stem + "-report.md")


def report_files(db: Path) -> list[Path]:
    """Every report written beside the database by default (Markdown, PDF, HTML)."""
    return [report_path(db), db.with_name(db.stem + "-report.pdf"), db.with_name(db.stem + "-report.html")]


def sealed_path(db: Path) -> Path:
    return Path(str(db) + ".sealed")


def backends() -> list[str]:
    out = []
    try:
        import cryptography  # noqa: F401
        out.append("aesgcm")
    except ImportError:
        pass
    if os.name == "nt":
        out.append("dpapi")
    return out


def _passphrase(confirm: bool) -> str:
    pw = os.environ.get("SHEPARD_OSINT_PASSPHRASE")
    if not pw:
        pw = getpass.getpass("Engagement passphrase: ")
        if confirm and getpass.getpass("Repeat passphrase: ") != pw:
            raise ValueError("passphrases do not match")
    if confirm and len(pw) < 12:
        raise ValueError("use a passphrase of at least 12 characters")
    return pw


SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1}
_KEY_CACHE: dict[tuple, bytes] = {}  # so verifying a fresh seal does not prompt again


def _aes_key(pw: str, salt: bytes, params: dict) -> bytes:
    key = (pw, salt, tuple(sorted(params.items())))
    if key not in _KEY_CACHE:
        _KEY_CACHE.clear()
        _KEY_CACHE[key] = hashlib.scrypt(pw.encode(), salt=salt, maxmem=512 * 1024 * 1024, dklen=32, **params)
    return _KEY_CACHE[key]


def _encrypt(data: bytes, backend: str) -> tuple[dict, bytes]:
    if backend == "aesgcm":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        pw = _passphrase(True)
        ct = AESGCM(_aes_key(pw, salt, SCRYPT)).encrypt(nonce, data, MAGIC)
        _SESSION["pw"] = pw
        return {"backend": backend, "salt": salt.hex(), "nonce": nonce.hex(), "kdf": {"scrypt": SCRYPT}}, ct
    if backend == "dpapi":
        return {"backend": backend}, _dpapi(data, protect=True)
    raise ValueError(f"unknown backend {backend}")


def _decrypt(header: dict, ct: bytes) -> bytes:
    if header["backend"] == "aesgcm":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        params = (header.get("kdf") or {}).get("scrypt") or {"n": 2 ** 15, "r": 8, "p": 1}
        key = _aes_key(_SESSION.get("pw") or _passphrase(False), bytes.fromhex(header["salt"]), params)
        try:
            return AESGCM(key).decrypt(bytes.fromhex(header["nonce"]), ct, MAGIC)
        except Exception:
            raise ValueError("wrong passphrase or corrupted sealed file") from None
    if header["backend"] == "dpapi":
        return _dpapi(ct, protect=False)
    raise ValueError(f"unknown backend {header['backend']}")


def seal(db: Path, evidence_dir: Path, backend: str | None = None) -> Path:
    if Path(str(db) + ".lock").exists():
        raise RuntimeError("a run holds the engagement lock; stop it before sealing")
    out = sealed_path(db)
    if out.exists():
        raise RuntimeError(f"{out} already exists")
    available = backends()
    backend = backend or (available[0] if available else None)
    if backend not in available:
        raise RuntimeError("no encryption backend available: install `cryptography` (aesgcm) "
                           "or run on Windows (dpapi)")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in (db, Path(str(db) + "-journal"), *report_files(db)):
            if p.exists():
                z.write(p, p.name)
        if evidence_dir.is_dir():
            for f in sorted(evidence_dir.iterdir()):
                if f.is_file():
                    z.write(f, f"{evidence_dir.name}/{f.name}")
    plain = buf.getvalue()
    _SESSION.clear()
    header, ct = _encrypt(plain, backend)
    header["sha256"] = hashlib.sha256(plain).hexdigest()
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=".tmp-seal-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(MAGIC + json.dumps(header).encode() + b"\n" + ct)
            f.flush()
            os.fsync(f.fileno())
        # Prove the sealed file decrypts to exactly what we packed before deleting anything.
        if _open(Path(tmp)) != plain:
            raise RuntimeError("seal verification failed; plaintext kept")
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    finally:
        _SESSION.clear()
    db.unlink()
    Path(str(db) + "-journal").unlink(missing_ok=True)
    for p in report_files(db):
        p.unlink(missing_ok=True)
    if evidence_dir.is_dir():
        shutil.rmtree(evidence_dir)
    return out


def _open(path: Path) -> bytes:
    raw = path.read_bytes()
    if not raw.startswith(MAGIC):
        raise ValueError(f"{path} is not a sealed engagement")
    head, _, ct = raw[len(MAGIC):].partition(b"\n")
    header = json.loads(head)
    plain = _decrypt(header, ct)
    if hashlib.sha256(plain).hexdigest() != header["sha256"]:
        raise ValueError("sealed contents failed integrity check")
    return plain


def unseal(db: Path, evidence_dir: Path) -> None:
    src = sealed_path(db)
    if not src.exists():
        raise FileNotFoundError(f"{src} not found")
    if db.exists() or evidence_dir.exists():
        raise RuntimeError("plaintext engagement files already exist; refusing to overwrite")
    plain = _open(src)
    allowed_top = {db.name, db.name + "-journal", evidence_dir.name, *(p.name for p in report_files(db))}
    with zipfile.ZipFile(io.BytesIO(plain)) as z:
        for name in z.namelist():
            parts = Path(name).parts
            if (not parts or parts[0] not in allowed_top or ".." in parts or Path(name).is_absolute()
                    or len(parts) > 2):
                raise ValueError(f"unexpected path in sealed archive: {name!r}")
        z.extractall(db.parent)
    from .fsutil import restrict_dir, restrict_file
    restrict_file(db)
    for p in report_files(db):
        restrict_file(p)
    if evidence_dir.is_dir():
        restrict_dir(evidence_dir)
        for f in evidence_dir.iterdir():
            restrict_file(f)
    src.unlink()


# ---- Windows DPAPI via ctypes ------------------------------------------------
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("DPAPI is only available on Windows")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    entropy_bytes = b"osint-harness-seal-v1"
    ebuf = ctypes.create_string_buffer(entropy_bytes, len(entropy_bytes))
    entropy = _Blob(len(entropy_bytes), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(blob_out))
    if not ok:
        raise ValueError(f"DPAPI {'protect' if protect else 'unprotect'} failed (error {ctypes.GetLastError()}); "
                         "a dpapi seal can only be opened by the same Windows user on the same machine")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)
