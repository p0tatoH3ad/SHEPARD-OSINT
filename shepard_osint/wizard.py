"""`shepard new`: create an engagement step by step.

1. Who is the principal, and the engagement's short name.
2. A consent document prepared from the template, for the principal to sign. The *signed* copy (a scan or PDF,
   never the unsigned template) is what the engagement is bound to, by SHA-256. There is no way to skip this.
3. Seeds: the principal's own selectors, with a warning when only a name is given (namesakes).
4. Optional: API keys, and face matching (a second, separate signed consent).
"""
from __future__ import annotations

import hashlib
import shutil
from datetime import date
from pathlib import Path

from .paths import engagements_root, slug

TEMPLATES = Path(__file__).with_name("templates")
STRONG = ("email", "username", "phone", "domain")


def _ask(prompt: str, default: str | None = None) -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{hint}: ").strip()
    except EOFError:
        val = ""
    return val or (default or "")


def _yes(prompt: str, default: bool = False) -> bool:
    ans = _ask(f"{prompt} ({'Y/n' if default else 'y/N'})").lower()
    return default if not ans else ans in ("y", "yes")


def _list(prompt: str) -> list[str]:
    return [v.strip() for v in _ask(prompt).replace(";", ",").split(",") if v.strip()]


def prepare_consent(template: str, folder: Path, name: str, principal: str, retention: int, kind: str) -> Path:
    text = (TEMPLATES / template).read_text(encoding="utf-8").format(
        principal=principal, engagement=name, date=date.today().isoformat(), retention_days=retention)
    out = folder / f"{kind}-{name}-TO-SIGN.md"
    out.write_text(text, encoding="utf-8")
    return out


def take_signed(folder: Path, unsigned: Path, kind: str) -> Path:
    """Ask for the signed copy; refuse the unsigned template itself. Copies it into the engagement folder."""
    unsigned_hash = hashlib.sha256(unsigned.read_bytes()).hexdigest()
    while True:
        raw = _ask(f"Path to the SIGNED {kind} document (scan/PDF), or Enter to stop here")
        if not raw:
            raise SystemExit(f"Stopped. Sign {unsigned}, then run `shepard new` again.")
        p = Path(raw.strip('"')).expanduser()
        if not p.is_file():
            print(f"  Not found: {p}")
            continue
        if hashlib.sha256(p.read_bytes()).hexdigest() == unsigned_hash:
            print("  That is the unsigned template. Have it signed (print and scan, or sign the PDF), then give "
                  "the signed file.")
            continue
        dest = folder / f"{kind}-signed{p.suffix.lower() or '.pdf'}"
        if p.resolve() != dest.resolve():
            shutil.copyfile(p, dest)
        return dest


def run() -> int:
    from .__main__ import main as cli
    print("New SHEPARD-OSINT engagement. Authorized use only: the principal must consent in writing.\n")
    principal = _ask("Principal's full name (the person who consented)")
    if not principal:
        print("A principal's name is required.")
        return 1
    name = _ask("Short name for this engagement", slug(principal))
    name = slug(name)
    folder = engagements_root() / name
    db = folder / f"{name}.db"
    if db.exists():
        print(f"{db} already exists. Choose another short name, or `shepard start {name}`.")
        return 1
    try:
        retention = int(_ask("Delete everything after how many days", "30"))
    except ValueError:
        retention = 30
    folder.mkdir(parents=True, exist_ok=True)

    unsigned = prepare_consent("assessment-agreement.md", folder, name, principal, retention, "consent")
    print(f"\nConsent document prepared: {unsigned}\n"
          "Have the principal read and sign it (print and scan, or sign as a PDF), save it, then continue.")
    signed = take_signed(folder, unsigned, "consent")
    if cli(["--db", str(db), "init", "--principal", principal, "--consent", str(signed),
            "--retention-days", str(retention)]) != 0:
        return 1

    print("\nSeeds: the principal's own details. The more, the better the results.\n"
          "Separate several with commas; press Enter to skip any.")
    seeds = {"email": _list("Email addresses"), "username": _list("Usernames / handles"),
             "phone": _list("Phone numbers"), "domain": _list("Domains they own"),
             "address": _list("City/state or full address")}
    if not any(seeds[k] for k in STRONG):
        print("  With only a name, most results will belong to other people with the same name (namesakes).")
        if not _yes("  Continue with the name only?"):
            seeds["email"] = _list("Email addresses")
            seeds["username"] = _list("Usernames / handles")
    args = ["--db", str(db), "seed", "--name", principal]
    for flag, values in seeds.items():
        for v in values:
            args += [f"--{flag}", v]
    if cli(args) != 0:
        return 1

    if _yes("\nSet up API keys now (Brave search, HIBP, People Data Labs, Twilio)?"):
        from .keycmd import interactive_set
        interactive_set()

    if _yes("\nEnable face matching? (needs a second, separate signed consent; default no)"):
        bio = prepare_consent("biometric-agreement.md", folder, name, principal, retention, "biometric-consent")
        print(f"Biometric consent prepared: {bio}")
        signed_bio = take_signed(folder, bio, "biometric-consent")
        if cli(["--db", str(db), "biometrics", "--consent", str(signed_bio)]) == 0:
            photo = _ask("Optional: a clear photo of the principal, one face (Enter to skip)")
            if photo:
                cli(["--db", str(db), "seed", "--photo", photo.strip('"')])

    print(f"\nEngagement '{name}' is ready in {folder}\nNext:  shepard start {name}")
    return 0
