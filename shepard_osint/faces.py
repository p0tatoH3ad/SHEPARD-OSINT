"""Face matching against the principal: boosts confidence in images (and the accounts that use them)
whose faces match the principal's reference photos.

What counts as a reference (the principal's face):
  * a photo the principal provided (`seed --photo`),
  * images of findings the analyst confirmed, and
  * images of findings an investigating agent assessed `strong_for` (high confidence it is the principal's)
    that the skeptic has not doubted.
Only reference images showing exactly one face are used. Matches are never used as references, so a
mistake cannot snowball.

Safeguards (faces are biometric data):
  * off unless the engagement has a separate, written biometric consent (`biometrics --consent <doc>`),
    re-verified (present, unchanged) on every pass, like the main consent;
  * only images the harness has already collected for this engagement are compared; there is no face
    search on the web and nothing is sent to any service;
  * third parties' images are never compared, and a candidate that shows someone else is just a non-match;
  * no face template is stored: the worker computes them in memory and returns only similarity scores;
  * a match only ever raises confidence (resolver feature `face_match`); a non-match changes nothing.

The comparison runs in a separate process (face_worker.py) under a Python that has OpenCV, using
OpenCV Zoo's YuNet detector (MIT) and SFace recognizer (Apache-2.0), downloaded once by `face-setup`
from a pinned commit and verified by SHA-256.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from .config import home
from .db import Store, now, sha256_file
from .evidence import EvidenceStore
from .models import EntityType

log = logging.getLogger(__name__)

ZOO = "https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/"
MODELS = {
    "detector": ("face_detection_yunet_2023mar.onnx", ZOO + "face_detection_yunet/face_detection_yunet_2023mar.onnx",
                 "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4"),
    "recognizer": ("face_recognition_sface_2021dec.onnx",
                   ZOO + "face_recognition_sface/face_recognition_sface_2021dec.onnx",
                   "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79"),
}
MATCH = 0.45    # SFace cosine score: probable match (OpenCV's published same-person cut-off is 0.363;
                # stricter here because each photo is compared with up to 10 references)
STRONG = 0.60   # match
MAX_REFS = 10
MAX_AGENT_REFS = 3
BATCH = 200
PROFILE_RELS = ("PROFILE_IMAGE",)
WORKER = Path(__file__).with_name("face_worker.py")
PHOTO_PREFIX = "photo:sha256:"
_PYTHON: list[str] | None = None
_PYTHON_MISS = 0.0


# ---- setup ------------------------------------------------------------------------------------------
def models_dir() -> Path:
    return home() / "models"


def model_paths() -> dict[str, Path] | None:
    out = {}
    for key, (name, _url, digest) in MODELS.items():
        p = models_dir() / name
        if not p.is_file() or sha256_file(p) != digest:
            return None
        out[key] = p
    return out


def setup_models() -> list[str]:
    """Download the two models from the pinned OpenCV Zoo commit; refuse anything that fails its hash."""
    d = models_dir()
    d.mkdir(parents=True, exist_ok=True)
    done = []
    for name, url, digest in MODELS.values():
        target = d / name
        if target.is_file() and sha256_file(target) == digest:
            done.append(f"{name}: already present")
            continue
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".dl-")
        os.close(fd)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "shepard-osint-face-setup"})
            with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f)
            got = sha256_file(Path(tmp))
            if got != digest:
                raise RuntimeError(f"{name}: SHA-256 mismatch (got {got[:16]}...); not installed")
            os.replace(tmp, target)
            done.append(f"{name}: downloaded and verified")
        finally:
            Path(tmp).unlink(missing_ok=True)
    return done


def find_python() -> list[str] | None:
    """A Python whose OpenCV is >= 4.8.1 (the release that fixed libwebp CVE-2023-4863): SHEPARD_OSINT_FACE_PYTHON,
    this interpreter, or another installed one. A failed search is retried after a minute, not cached for good."""
    global _PYTHON, _PYTHON_MISS
    if _PYTHON:
        return _PYTHON
    if _PYTHON_MISS and time.monotonic() - _PYTHON_MISS < 60:
        return None
    candidates = []
    env = os.environ.get("SHEPARD_OSINT_FACE_PYTHON")
    if env:
        candidates.append(shlex.split(env, posix=os.name != "nt"))
    from .tools import venv_bin, venvs_dir
    private = venv_bin(venvs_dir() / "faces", "python")  # made by `shepard setup faces`
    if private.is_file():
        candidates.append([str(private)])
    if importlib.util.find_spec("cv2") is not None:
        candidates.append([sys.executable])
    if os.name == "nt" and shutil.which("py"):
        candidates += [["py", f"-3.{m}"] for m in (13, 12, 11)]
    candidates += [[n] for n in ("python3.13", "python3.12", "python3.11") if shutil.which(n)]
    probe = ("import sys, cv2; v = tuple(int(x) for x in cv2.__version__.split('.')[:3]); "
             "sys.exit(0 if v >= (4, 8, 1) and hasattr(cv2, 'FaceRecognizerSF') else 3)")
    for cmd in candidates:
        cmd = [c.strip('"') for c in cmd]
        try:
            r = subprocess.run([*cmd, "-I", "-c", probe], capture_output=True, timeout=60,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode == 0:
                _PYTHON = cmd
                return _PYTHON
        except (OSError, subprocess.SubprocessError):
            continue
    _PYTHON_MISS = time.monotonic()
    return None


# ---- consent ------------------------------------------------------------------------------------------
_HASHES: dict[tuple, str] = {}


def _hash(path: Path) -> str | None:
    """SHA-256 of a file, cached on (path, size, mtime) so rescoring can re-check consent cheaply."""
    try:
        st = path.stat()
    except OSError:
        return None
    key = (str(path), st.st_size, st.st_mtime_ns)
    if key not in _HASHES:
        if len(_HASHES) > 64:
            _HASHES.clear()
        _HASHES[key] = sha256_file(path)
    return _HASHES[key]


def consent_status(store: Store) -> dict | None:
    eng = store.engagement()
    row = store.conn.execute("SELECT * FROM biometric_consent WHERE engagement_id=?", (eng["id"],)).fetchone()
    return dict(row) if row else None


def grant_consent(store: Store, document: Path) -> dict:
    """Record the principal's separate, signed consent to biometric processing. Starts from no results."""
    store.verify_consent()  # the engagement itself must be open and its main consent intact
    document = Path(document).resolve()
    if not document.is_file():
        raise FileNotFoundError(f"Biometric consent document not found: {document}")
    eng = store.engagement()
    digest = sha256_file(document)
    if digest == eng["consent_sha256"]:
        raise ValueError("biometric consent must be its own signed document, not the engagement consent")
    store.conn.execute("DELETE FROM face_match")  # a new consent never revives results computed under an old one
    store.conn.execute(
        "INSERT INTO biometric_consent VALUES (?,?,?,?) ON CONFLICT(engagement_id) DO UPDATE SET "
        "document_path=excluded.document_path, document_sha256=excluded.document_sha256, granted_at=excluded.granted_at",
        (eng["id"], str(document), digest, now()))
    store.conn.commit()
    return consent_status(store)


def revoke_consent(store: Store) -> int:
    """Turn face matching off and delete every face-match result (then compact the file)."""
    eng = store.engagement()
    n = store.conn.execute("DELETE FROM face_match").rowcount
    store.conn.execute("DELETE FROM biometric_consent WHERE engagement_id=?", (eng["id"],))
    store.conn.commit()
    store.conn.execute("VACUUM")
    return n


def _consent_problem(store: Store) -> str | None:
    eng = store.engagement()
    if not eng:
        return "no engagement"
    if eng["closed_at"]:
        return "engagement is closed"
    if eng["retention_until"] and now() > eng["retention_until"]:
        return "engagement is past its retention date"
    if _hash(Path(eng["consent_path"])) != eng["consent_sha256"]:
        return "engagement consent document missing or changed"
    c = consent_status(store)
    if not c:
        return "face matching needs biometric consent: `biometrics --consent <signed document>`"
    got = _hash(Path(c["document_path"]))
    if got is None:
        return "biometric consent document missing"
    if got != c["document_sha256"]:
        return "biometric consent document has changed since it was recorded"
    return None


def verify_consent(store: Store) -> None:
    problem = _consent_problem(store)
    if problem:
        raise RuntimeError(problem)


def available(store: Store) -> tuple[bool, str]:
    problem = _consent_problem(store)
    if problem:
        return False, problem
    if model_paths() is None:
        return False, "face models not installed: run `face-setup`"
    if find_python() is None:
        return False, "no Python with OpenCV >= 4.8.1 found: `py -3.12 -m pip install opencv-python-headless` " \
                      "(or set SHEPARD_OSINT_FACE_PYTHON)"
    return True, ""


# ---- photo seed -----------------------------------------------------------------------------------------
def seed_photo(engine, path: Path) -> str:
    """The principal's own photo as a reference face: stored as evidence, seeded as an Image entity."""
    store = engine.store
    verify_consent(store)
    data = Path(path).read_bytes()
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("photo is larger than 10 MB")
    digest = engine.evidence.put(data)
    return engine.seed(EntityType.IMAGE, PHOTO_PREFIX + digest)


# ---- matching -------------------------------------------------------------------------------------------
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _image_evidence(store: Store, img) -> str | None:
    """sha256 of the stored bytes of an Image entity (a fetched image URL or a seeded photo)."""
    if img["value"].startswith(PHOTO_PREFIX):
        digest = img["value"][len(PHOTO_PREFIX):]
    else:
        row = store.conn.execute(
            "SELECT evidence_sha256 FROM observation WHERE input_entity=? AND collector='image' "
            "AND evidence_sha256 IS NOT NULL ORDER BY retrieved_at DESC LIMIT 1", (img["id"],)).fetchone()
        digest = row["evidence_sha256"] if row else None
    # The digest becomes a file name inside the evidence folder: it must be a bare SHA-256, never a path.
    return digest if digest and _SHA256.fullmatch(digest) else None


def _is_photo(img) -> bool:
    v = img["value"]
    if img["etype"] != EntityType.IMAGE.value:
        return False
    if v.startswith(PHOTO_PREFIX):
        return bool(img["is_subject"])  # only a photo the analyst seeded; nothing else can mint one
    return v.startswith(("http://", "https://"))


def _excluded(img, labels) -> bool:
    return bool(img["is_third_party"]) or labels.get(img["id"]) in ("rejected", "namesake")


def _profile_photos(store: Store, account_id: str) -> list:
    """Only an account's own profile photo stands for its owner's face (not every image on a page)."""
    return [n for n in store.neighbors(account_id, "out") if n["rel"] in PROFILE_RELS and _is_photo(n)]


def _face_boosted(ent) -> bool:
    try:
        return bool((json.loads(ent["features"] or "{}").get("contrib") or {}).get("face_match"))
    except ValueError:
        return False


def references(store: Store) -> list:
    """The principal's reference faces, strongest first (at most MAX_REFS):
      1. photos the analyst seeded (`seed --photo`);
      2. images the analyst confirmed, and profile photos of accounts the analyst confirmed;
      3. profile photos of accounts an agent assessed strong_for, only while the skeptic has not doubted it,
         its confidence is >= 0.8 *without* any face boost, and the photo itself was never face-matched
         (at most MAX_AGENT_REFS). A match therefore never becomes a reference, and an agent cannot turn
         a page's or a stranger's photo into "the principal" beyond those caps."""
    labels = store.labels()
    matched = {r["image_id"] for r in store.conn.execute(
        "SELECT image_id FROM face_match WHERE similarity >= ?", (MATCH,))}
    seeded, confirmed, agent = [], [], []
    for e in store.entities():
        if _excluded(e, labels):
            continue
        if e["etype"] == EntityType.IMAGE.value and _is_photo(e):
            if e["is_subject"]:
                seeded.append(e)
            elif labels.get(e["id"]) == "confirmed":
                confirmed.append(e)
        elif e["etype"] == EntityType.ACCOUNT.value:
            if e["is_subject"] or labels.get(e["id"]) == "confirmed":
                confirmed += _profile_photos(store, e["id"])
            else:
                res = store.latest_assessment(e["id"], "resolver")
                doubt = store.latest_assessment(e["id"], "skeptic")
                if ((res or {}).get("verdict") == "strong_for" and (doubt or {}).get("verdict") != "doubtful"
                        and e["confidence"] >= 0.8 and not _face_boosted(e)):
                    agent += [(e["confidence"], p) for p in _profile_photos(store, e["id"]) if p["id"] not in matched]
    agent = [p for _, p in sorted(agent, key=lambda t: -t[0])][:MAX_AGENT_REFS]
    out = {}
    for img in seeded + confirmed + agent:
        if not _excluded(img, labels) and img["id"] not in out:
            out[img["id"]] = img
    return list(out.values())[:MAX_REFS]


def face_pass(store: Store, evidence: EvidenceStore, run=None) -> dict:
    """Compare every collected, non-third-party photo with the principal's reference faces and record the
    best similarity. Results are cached per reference set, so a pass only does new work. `run` replaces
    the worker call in tests."""
    if run is None:
        ok, why = available(store)
        if not ok:
            return {"skipped": why}
    else:
        try:  # tests inject the worker, but never skip the consent gate
            verify_consent(store)
        except RuntimeError as e:
            return {"skipped": str(e)}
    plan = plan_pass(store, evidence)
    if "request" not in plan:
        return plan
    return record_pass(store, plan, (run or _run_worker)(plan["request"]))


def plan_pass(store: Store, evidence: EvidenceStore) -> dict:
    """Database half (call on the store's thread): references, candidates and the worker request.
    Also deletes results that no longer apply: computed against a different set of references, or for
    images since marked third-party, rejected or namesake."""
    labels = store.labels()
    refs = [(r, _image_evidence(store, r)) for r in references(store)]
    refs = [(r, d) for r, d in refs if d and (evidence.root / d).is_file()]
    ref_set = hashlib.sha256("|".join(sorted(f"{r['id']}:{d}" for r, d in refs)).encode()).hexdigest()
    stale = [row["image_id"] for row in store.conn.execute(
        "SELECT f.image_id, f.ref_set, e.is_third_party, e.id FROM face_match f LEFT JOIN entity e ON e.id=f.image_id")
             if row["ref_set"] != ref_set or row["id"] is None or _excluded(row, labels)]
    if stale:
        store.conn.executemany("DELETE FROM face_match WHERE image_id=?", [(i,) for i in stale])
        store.conn.commit()
    if not refs:
        return {"references": 0, "compared": 0, "matches": 0, "cleared": len(stale),
                "note": "no reference photo of the principal yet"}
    ref_ids = {r["id"] for r, _ in refs}
    done = {row["image_id"] for row in store.conn.execute("SELECT image_id FROM face_match WHERE ref_set=?", (ref_set,))}
    cands = []
    for img in store.conn.execute("SELECT * FROM entity WHERE etype=? AND merged_into IS NULL", (EntityType.IMAGE.value,)):
        if img["id"] in ref_ids or img["id"] in done or _excluded(img, labels) or not _is_photo(img):
            continue
        d = _image_evidence(store, img)
        if d and (evidence.root / d).is_file():
            cands.append((img, d))
    if not cands:
        return {"references": len(refs), "compared": 0, "matches": 0, "cleared": len(stale)}
    request = {"refs": [str(evidence.root / d) for _, d in refs], "candidates": [str(evidence.root / d) for _, d in cands]}
    return {"request": request, "refs": [r["id"] for r, _ in refs], "cands": [c["id"] for c, _ in cands],
            "ref_set": ref_set, "cleared": len(stale)}


def record_pass(store: Store, plan: dict, out: dict) -> dict:
    """Database half (call on the store's thread): store the worker's similarities. Consent is checked again:
    it may have been revoked while the worker ran."""
    problem = _consent_problem(store)
    if problem:
        return {"skipped": problem}
    refs, cands, ref_set = plan["refs"], plan["cands"], plan["ref_set"]
    ref_rows = out.get("refs") or []
    stamp = now()
    matches = 0
    for img_id, res in zip(cands, out.get("candidates") or []):
        best, ri = res.get("best"), res.get("ref")
        ref_id = refs[ri] if isinstance(ri, int) and 0 <= ri < len(refs) else None
        sim = float(best) if isinstance(best, (int, float)) and -1.0 <= best <= 1.0 else None
        if sim is not None and sim >= MATCH:
            matches += 1
        store.conn.execute(
            "INSERT INTO face_match VALUES (?,?,?,?,?,?) ON CONFLICT(image_id) DO UPDATE SET "
            "ref_image_id=excluded.ref_image_id, similarity=excluded.similarity, faces=excluded.faces, "
            "ref_set=excluded.ref_set, computed_at=excluded.computed_at",
            (img_id, ref_id, sim, max(0, min(int(res.get("faces") or 0), 1000)), ref_set, stamp))
    store.conn.commit()
    return {"references": len(refs), "references_used": sum(1 for r in ref_rows if r.get("used")),
            "compared": len(cands), "matches": matches, "cleared": plan.get("cleared", 0)}


_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "http_proxy", "https_proxy", "all_proxy",
               "ftp_proxy")


def _run_worker(request: dict) -> dict:
    """Run the OpenCV worker in batches. It decodes untrusted images, so it gets no secrets, no proxy settings,
    pixel and size caps, and a timeout per batch. It is not sandboxed beyond that (see README)."""
    py = find_python()
    paths = model_paths()
    if not py or not paths:
        raise RuntimeError("face matching is not set up")
    from .collectors.base import tool_env
    env = {k: v for k, v in tool_env().items() if k not in _PROXY_VARS}
    env["OPENCV_IO_MAX_IMAGE_PIXELS"] = str(40_000_000)
    env["NO_PROXY"] = "*"
    cands = request["candidates"]
    merged = {"refs": None, "candidates": [], "references_used": 0}
    for i in range(0, max(len(cands), 1), BATCH):
        req = {"detector": str(paths["detector"]), "recognizer": str(paths["recognizer"]),
               "refs": request["refs"], "candidates": cands[i:i + BATCH]}
        try:
            r = subprocess.run([*py, "-I", str(WORKER)], input=json.dumps(req), capture_output=True, text=True,
                               timeout=300, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise RuntimeError("face worker timed out") from None
        if r.returncode != 0:
            log.warning("face worker exited %s: %s", r.returncode, r.stderr.strip()[-500:])
            raise RuntimeError(f"face worker failed (exit {r.returncode}); details are in the harness log")
        try:
            out = json.loads(r.stdout)
        except ValueError:
            raise RuntimeError("face worker returned no result") from None
        merged["refs"] = merged["refs"] or out.get("refs")
        merged["references_used"] = out.get("references_used", 0)
        merged["candidates"] += out.get("candidates") or []
    return merged


# ---- resolver feature ------------------------------------------------------------------------------------
def similarity_for(store: Store, ent) -> tuple[float, int] | None:
    """Best face similarity (and how many faces that photo shows) for an image, or for the profile photo of an
    account. Nothing for other entity types: a page that merely shows the principal's photo is not theirs.
    Nothing at all unless biometric consent is currently valid (re-checked, cached on file size/mtime)."""
    if ent["etype"] == EntityType.IMAGE.value:
        ids = [ent["id"]]
    elif ent["etype"] == EntityType.ACCOUNT.value:
        ids = [n["id"] for n in store.neighbors(ent["id"], "out") if n["rel"] in PROFILE_RELS]
    else:
        return None
    if not ids or _consent_problem(store):
        return None
    labels = store.labels()
    best = None
    for row in store.conn.execute(
            f"SELECT f.similarity, f.faces, e.id, e.is_third_party FROM face_match f JOIN entity e ON e.id=f.image_id "
            f"WHERE f.image_id IN ({','.join('?' * len(ids))}) AND f.similarity IS NOT NULL", ids):
        if _excluded(row, labels):
            continue
        if best is None or row["similarity"] > best[0]:
            best = (row["similarity"], row["faces"])
    return best


def feature(match: tuple[float, int] | float | None) -> float:
    """1.0 match, 0.5 probable match (or any match in a photo that shows several faces), else 0."""
    if match is None:
        return 0.0
    sim, faces = match if isinstance(match, tuple) else (match, 1)
    if sim < MATCH:
        return 0.0
    return 1.0 if sim >= STRONG and faces <= 1 else 0.5
