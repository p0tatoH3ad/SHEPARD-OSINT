"""Face comparison worker. Runs as a separate process under a Python that has OpenCV.

    <python> -I face_worker.py      (JSON request on stdin, JSON result on stdout)

Request: {"detector": path, "recognizer": path, "refs": [path, ...], "candidates": [path, ...]}
Result:  {"refs": [{"faces": n, "used": bool}], "candidates": [{"faces": n, "best": float|null, "ref": int|null}],
          "references_used": n}

Only the principal's reference photos are turned into face templates, and only one face per reference
(a reference with no face or several faces is not used). Every face found in a candidate image is compared
with those templates and only the best cosine similarity is returned. Templates live in memory for the life
of this process and are never written anywhere, so no biometric template of anyone is stored.

Uses OpenCV's YuNet detector (MIT) and SFace recognizer (Apache-2.0). Deliberately standard library + cv2 +
numpy only, and it never touches the network.
"""
from __future__ import annotations

import json
import os
import sys

MAX_BYTES = 10 * 1024 * 1024
MAX_SIDE = 800           # downscale first: YuNet is least sure of very large (close-up) faces
MIN_FACE = 36            # px: smaller faces are too unreliable to compare
DETECT_SCORE = 0.85      # detector confidence needed to count a face


def _load(path: str):
    import cv2
    import numpy as np
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            data = np.frombuffer(f.read(), dtype=np.uint8)
        img = cv2.imdecode(data, cv2.IMREAD_COLOR)
    except (OSError, cv2.error):
        return None
    if img is None or img.ndim != 3:
        return None
    h, w = img.shape[:2]
    scale = MAX_SIDE / max(h, w)
    if scale < 1:
        img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    return img


def _faces(detector, img):
    h, w = img.shape[:2]
    detector.setInputSize((w, h))
    _, found = detector.detect(img)
    if found is None:
        return []
    return [f for f in found if f[14] >= DETECT_SCORE and min(f[2], f[3]) >= MIN_FACE]


def main() -> int:
    os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(40_000_000))  # refuse decompression bombs
    import cv2

    req = json.loads(sys.stdin.read(20_000_000))
    detector = cv2.FaceDetectorYN.create(str(req["detector"]), "", (320, 320), DETECT_SCORE, 0.3, 50)
    recognizer = cv2.FaceRecognizerSF.create(str(req["recognizer"]), "")

    def template(img, face):
        return recognizer.feature(recognizer.alignCrop(img, face))

    refs_out, ref_feats = [], []
    for path in req.get("refs", [])[:10]:
        try:  # one odd image must not stop the rest
            img = _load(path)
            faces = _faces(detector, img) if img is not None else []
            used = len(faces) == 1  # a group photo cannot say which face is the principal's
            if used:
                ref_feats.append(template(img, faces[0]))
            refs_out.append({"faces": len(faces), "used": used})
        except cv2.error:
            refs_out.append({"faces": 0, "used": False, "error": "unprocessable"})

    cands_out = []
    for path in req.get("candidates", [])[:500]:
        img = _load(path)
        if img is None:
            cands_out.append({"faces": 0, "best": None, "ref": None, "error": "unreadable"})
            continue
        try:  # one odd image must not stop the rest
            faces = _faces(detector, img)
            best, ref = None, None
            for face in faces if ref_feats else []:
                feat = template(img, face)
                for i, rf in enumerate(ref_feats):
                    s = float(recognizer.match(feat, rf, cv2.FaceRecognizerSF_FR_COSINE))
                    if best is None or s > best:
                        best, ref = s, i
            cands_out.append({"faces": len(faces), "best": None if best is None else round(best, 4), "ref": ref})
        except cv2.error:
            cands_out.append({"faces": 0, "best": None, "ref": None, "error": "unprocessable"})
    ref_index = [i for i, r in enumerate(refs_out) if r["used"]]  # map template index -> request index
    for c in cands_out:
        if c["ref"] is not None:
            c["ref"] = ref_index[c["ref"]]
    json.dump({"refs": refs_out, "candidates": cands_out, "references_used": len(ref_feats)}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
