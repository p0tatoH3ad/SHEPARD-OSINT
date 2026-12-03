"""Images (avatars, photos): content identity and embedded metadata.

* Content hashes become entities (`sha256:...`, and `dhash:...` when Pillow is
  installed), so the same avatar used on two accounts links them in the graph:
  strong evidence that both belong to the same person (resolver `same_image`).
* `exif` (needs exiftool on PATH) extracts GPS coordinates, camera serials and
  author fields. GPS in a principal's photo is often their home: a top risk finding.
  It is a separate collector so a missing exiftool shows up once, as a collector
  that did not run, rather than as a warning on every image.

Only the principal's linked images reach this collector (pivot rules). Face matching, when the engagement
has biometric consent, works on the bytes stored here as evidence (see faces.py); this collector does none.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import shutil
import tempfile
from pathlib import Path

from ..models import EntityType, Hit, Result
from .base import Collector, run_tool, safe_text

MAX_IMAGE = 10 * 1024 * 1024
IMAGE_TYPES = ("image/",)


class ImageMeta(Collector):
    name = "image"
    consumes = {EntityType.IMAGE}
    min_interval = 0.5
    retries = 1
    min_confidence = 0.4
    requires_corroboration = False
    acts_on_unverified = True  # fetching a public image is passive
    value = 0.7

    def limitations(self) -> list[str]:
        try:
            import PIL  # noqa: F401
            return []
        except ImportError:
            return ["Pillow not installed: only exact avatar matches are detected (no perceptual hashing)"]

    def accepts(self, etype: EntityType, value: str) -> bool:
        return value.lower().startswith(("http://", "https://"))

    async def run(self, etype: EntityType, value: str) -> Result:
        body = await fetch_image(self, value)
        hits = [Hit(EntityType.IMAGE, "sha256:" + hashlib.sha256(body).hexdigest(), "IMAGE_CONTENT", 1.0,
                    value, evidence=body)]
        warnings = []
        dh = await asyncio.to_thread(dhash, body)  # decoding is CPU work: keep it off the event loop
        if dh:
            hits.append(Hit(EntityType.IMAGE, "dhash:" + dh, "IMAGE_PERCEPTUAL", 0.95, value))
        elif dh is None and not self.limitations():
            warnings.append("image could not be decoded for perceptual hashing")
        return Result(hits, warnings, {"bytes": len(body), "perceptual_hash": bool(dh)})


class ExifMeta(ImageMeta):
    name = "exif"
    value = 0.8

    def limitations(self) -> list[str]:
        return []

    def available(self) -> tuple[bool, str]:
        from ..tools import resolve
        return resolve("exiftool") is not None, "exiftool not installed: `shepard setup exiftool` (photo GPS/camera not checked)"

    async def run(self, etype: EntityType, value: str) -> Result:
        body = await fetch_image(self, value)
        meta = await exif(body)
        warnings = [f"exiftool: {safe_text(str(meta[k]), 200)}" for k in ("Error", "Warning") if meta.get(k)]
        return Result(exif_hits(meta, value), warnings, {"fields": len(meta)})


async def fetch_image(collector: Collector, url: str) -> bytes:
    """Fetch once per run; `image` and `exif` share the bytes."""
    cache = collector.ctx.pages if collector.ctx else {}
    key = "image:" + url
    if key not in cache:
        resp = await collector.fetch_public(url, IMAGE_TYPES, MAX_IMAGE)
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}")
        if len(cache) > 200:
            cache.pop(next(iter(cache)))
        cache[key] = resp.body
    return cache[key]


def dhash(body: bytes) -> str | None:
    """64-bit difference hash; survives re-compression and resizing. Needs Pillow."""
    try:
        from PIL import Image
    except ImportError:
        return None
    Image.MAX_IMAGE_PIXELS = 40_000_000  # refuse decompression bombs outright
    try:
        img = Image.open(io.BytesIO(body))
        img.draft("L", (64, 64))  # JPEG: decode at reduced size
        img = img.convert("L").resize((9, 8))
    except Exception:
        return None
    px = list(img.getdata())
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | int(px[row * 9 + col] > px[row * 9 + col + 1])
    return f"{bits:016x}"


async def exif(body: bytes) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "img"
        f.write_bytes(body)
        from ..tools import resolve
        code, out, err = await run_tool([resolve("exiftool") or "exiftool", "-j", "-n", "--", str(f)], 60)
    # A failed read must not look like "no GPS": raise so the task is an error, not done.
    try:
        data = json.loads(out)
    except ValueError:
        raise RuntimeError(f"exiftool exited {code} without JSON: {safe_text(err, 200)}") from None
    if not (isinstance(data, list) and data and isinstance(data[0], dict)):
        raise RuntimeError(f"exiftool exited {code} with unexpected output")
    return data[0]


def exif_hits(meta: dict, source: str) -> list[Hit]:
    hits = []
    lat, lon = meta.get("GPSLatitude"), meta.get("GPSLongitude")
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and (lat or lon):
        hits.append(Hit(EntityType.ADDRESS, f"GPS {lat:.5f},{lon:.5f}", "PHOTO_GPS", 0.9, source,
                        raw={"taken": meta.get("DateTimeOriginal"), "kind": "gps"}))
    for key in ("Artist", "OwnerName", "Creator", "By-line"):
        v = meta.get(key)
        if isinstance(v, str) and v.strip():
            hits.append(Hit(EntityType.PERSON, v, "PHOTO_AUTHOR", 0.5, source))
    serial = meta.get("SerialNumber") or meta.get("InternalSerialNumber")
    if serial:
        hits.append(Hit(EntityType.ORG, f"{meta.get('Make', '')} {meta.get('Model', '')} serial {serial}".strip(),
                        "CAMERA", 0.9, source, raw={"kind": "camera_serial"}))
    return hits
