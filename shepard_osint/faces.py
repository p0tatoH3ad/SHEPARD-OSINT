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
import re
import os
import shutil
import subprocess
import sys
import tempfile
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
MATCH = 0.40    # cosine similarity: same person (OpenCV's published SFace cut-off is 0.363)
STRONG = 0.55   # clearly the same person
WORKER = Path(__file__).with_name("face_worker.py")
PHOTO_PREFIX = "photo:sha256:"
_PYTHON: list[str] | None = None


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
    """A Python that can import cv2: SHEPARD_OSINT_FACE_PYTHON, this interpreter, or another installed one."""
    global _PYTHON
    if _PYTHON is not None:
        return _PYTHON or None
    candidates = []
    env = os.environ.get("SHEPARD_OSINT_FACE_PYTHON")
    if env:
        candidates.append(env.split())
    if importlib.util.find_spec("cv2") is not None:
        candidates.append([sys.executable])
    if os.name == "nt" and shutil.which("py"):
        candidates += [["py", f"-3.{m}"] for m in (13, 12, 11)]
    candidates += [[n] for n in ("python3.13", "python3.12", "python3.11") if shutil.which(n)]
    for cmd in candidates:
        try:
            r = subprocess.run([*cmd, "-I", "-c", "import cv2; cv2.FaceRecognizerSF"], capture_output=True,
                               timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode == 0:
                _PYTHON = cmd
                return cmd
        except (OSError, subprocess.SubprocessError):
            continue
    _PYTHON = []
    return None


# ---- consent ------------------------------------------------------------------------------------------
def consent_status(store: Store) -> dict | None:
    eng = store.engagement()
    row = store.conn.execute("SELECT * FROM biometric_consent WHERE engagement_id=?", (eng["id"],)).fetchone()
    return dict(row) if row else None


def grant_consent(store: Store, document: Path) -> dict:
    document = Path(document).resolve()
    if not document.is_file():
        raise FileNotFoundError(f"Biometric consent document not found: {document}")
    eng = store.engagement()
    store.conn.execute(
        "INSERT INTO biometric_consent VALUES (?,?,?,?) ON CONFLICT(engagement_id) DO UPDATE SET "
        "document_path=excluded.document_path, document_sha256=excluded.document_sha256, granted_at=excluded.granted_at",
        (eng["id"], str(document), sha256_file(document), now()))
    store.conn.commit()
    return consent_status(store)


def revoke_consent(store: Store) -> int:
    """Turn face matching off and delete every face-match result."""
    eng = store.engagement()
    n = store.conn.execute("DELETE FROM face_match").rowcount
    store.conn.execute("DELETE FROM biometric_consent WHERE engagement_id=?", (eng["id"],))
    store.conn.commit()
    return n


def verify_consent(store: Store) -> None:
    store.verify_consent()
    c = consent_status(store)
    if not c:
        raise RuntimeError("face matching needs biometric consent: `biometrics --consent <signed document>`")
    p = Path(c["document_path"])
    if not p.is_file():
        raise RuntimeError(f"biometric consent document missing: {p}")
    if sha256_file(p) != c["document_sha256"]:
        raise RuntimeError("biometric consent document has changed since it was recorded")


def available(store: Store) -> tuple[bool, str]:
    try:
        verify_consent(store)
    except RuntimeError as e:
        return False, str(e)
    if model_paths() is None:
        return False, "face models not installed: run `face-setup`"
    if find_python() is None:
        return False, "no Python with OpenCV found: `py -3.12 -m pip install opencv-python-headless` " \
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


_SHA256 = re.compile(r"[0-9a-f]{64}")


def _is_photo(img) -> bool:
    v = img["value"]
    if img["etype"] != EntityType.IMAGE.value:
        return False
    if v.startswith(PHOTO_PREFIX):
        return bool(img["is_subject"])  # only a photo the analyst seeded; nothing else can mint one
    return v.startswith(("http://", "https://"))


def reference_owners(store: Store) -> list:
    """Entities known to be the principal's strongly enough that their photos show the principal's face."""
    labels = store.labels()
    out = []
    for e in store.entities():
        if e["is_third_party"] or labels.get(e["id"]) in ("rejected", "namesake"):
            continue
        strong = e["is_subject"] or labels.get(e["id"]) == "confirmed"
        if not strong:
            res = store.latest_assessment(e["id"], "resolver")
            doubt = store.latest_assessment(e["id"], "skeptic")
            strong = ((res or {}).get("verdict") == "strong_for" and e["confidence"] >= 0.8
                      and (doubt or {}).get("verdict") != "doubtful")
        if strong:
            out.append(e)
    return out


def references(store: Store) -> list:
    refs = {}
    for owner in reference_owners(store):
        imgs = [owner] if _is_photo(owner) else [n for n in store.neighbors(owner["id"], "out") if _is_photo(n)]
        for img in imgs:
            if not img["is_third_party"]:
                refs[img["id"]] = img
    return list(refs.values())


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
    """Database half (call on the store's thread): references, candidates and the worker request."""
    refs = [(r, _image_evidence(store, r)) for r in references(store)]
    refs = [(r, d) for r, d in refs if d and (evidence.root / d).is_file()]
    if not refs:
        return {"references": 0, "compared": 0, "matches": 0, "note": "no reference photo of the principal yet"}
    ref_ids = {r["id"] for r, _ in refs}
    ref_set = hashlib.sha256("|".join(sorted(f"{r['id']}:{d}" for r, d in refs)).encode()).hexdigest()
    done = {row["image_id"] for row in store.conn.execute("SELECT image_id FROM face_match WHERE ref_set=?", (ref_set,))}
    labels = store.labels()
    cands = []
    for img in store.conn.execute("SELECT * FROM entity WHERE etype=? AND merged_into IS NULL", (EntityType.IMAGE.value,)):
        if (img["id"] in ref_ids or img["id"] in done or img["is_third_party"] or not _is_photo(img)
                or labels.get(img["id"]) in ("rejected", "namesake")):
            continue
        d = _image_evidence(store, img)
        if d and (evidence.root / d).is_file():
            cands.append((img, d))
    if not cands:
        return {"references": len(refs), "compared": 0, "matches": 0}
    request = {"refs": [str(evidence.root / d) for _, d in refs], "candidates": [str(evidence.root / d) for _, d in cands]}
    return {"request": request, "refs": [r["id"] for r, _ in refs], "cands": [c["id"] for c, _ in cands],
            "ref_set": ref_set}


def record_pass(store: Store, plan: dict, out: dict) -> dict:
    """Database half (call on the store's thread): store the worker's similarities."""
    refs, cands, ref_set = plan["refs"], plan["cands"], plan["ref_set"]
    ref_rows = out.get("refs") or []
    stamp = now()
    matches = 0
    for img_id, res in zip(cands, out.get("candidates") or []):
        best, ri = res.get("best"), res.get("ref")
        ref_id = refs[ri] if isinstance(ri, int) and 0 <= ri < len(refs) else None
        sim = float(best) if isinstance(best, (int, float)) else None
        if sim is not None and sim >= MATCH:
            matches += 1
        store.conn.execute(
            "INSERT INTO face_match VALUES (?,?,?,?,?,?) ON CONFLICT(image_id) DO UPDATE SET "
            "ref_image_id=excluded.ref_image_id, similarity=excluded.similarity, faces=excluded.faces, "
            "ref_set=excluded.ref_set, computed_at=excluded.computed_at",
            (img_id, ref_id, sim, int(res.get("faces") or 0), ref_set, stamp))
    store.conn.commit()
    return {"references": len(refs), "references_used": sum(1 for r in ref_rows if r.get("used")),
            "compared": len(cands), "matches": matches}


def _run_worker(request: dict) -> dict:
    py = find_python()
    paths = model_paths()
    if not py or not paths:
        raise RuntimeError("face matching is not set up")
    from .collectors.base import tool_env
    env = tool_env()
    env["OPENCV_IO_MAX_IMAGE_PIXELS"] = str(40_000_000)
    req = {"detector": str(paths["detector"]), "recognizer": str(paths["recognizer"]), **request}
    r = subprocess.run([*py, "-I", str(WORKER)], input=json.dumps(req), capture_output=True, text=True,
                       timeout=600, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0:
        raise RuntimeError(f"face worker failed: {r.stderr.strip()[-300:]}")
    try:
        return json.loads(r.stdout)
    except ValueError:
        raise RuntimeError("face worker returned no result") from None


# ---- resolver feature ------------------------------------------------------------------------------------
def similarity_for(store: Store, ent) -> float | None:
    """Best face similarity for an image entity, or for the photos an account/page links to."""
    if ent["etype"] == EntityType.IMAGE.value:
        ids = [ent["id"]]
    else:
        ids = [n["id"] for n in store.neighbors(ent["id"], "out") if n["etype"] == EntityType.IMAGE.value]
    if not ids:
        return None
    if store.conn.execute("SELECT 1 FROM biometric_consent LIMIT 1").fetchone() is None:
        return None  # consent withdrawn: results are deleted, and none may count meanwhile
    row = store.conn.execute(
        f"SELECT MAX(similarity) s FROM face_match WHERE image_id IN ({','.join('?' * len(ids))})", ids).fetchone()
    return row["s"] if row and row["s"] is not None else None


def feature(sim: float | None) -> float:
    if sim is None or sim < MATCH:
        return 0.0
    return 1.0 if sim >= STRONG else 0.5
