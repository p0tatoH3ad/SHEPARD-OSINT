"""Content-addressed evidence store: <db>_evidence/<sha256> next to the engagement DB.

Writes are atomic (temp file + os.replace) so a crash never leaves a truncated
file under a valid digest name, and reads verify the digest.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from .fsutil import restrict_dir, restrict_file


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        restrict_dir(self.root)

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.root / digest
        if path.exists() and self._valid(path, digest):
            return digest
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())  # durable before the rename, not just process-crash safe
            restrict_file(Path(tmp))
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return digest

    def get(self, digest: str) -> bytes:
        data = (self.root / digest).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"evidence {digest} is corrupt (hash mismatch)")
        return data

    @staticmethod
    def _valid(path: Path, digest: str) -> bool:
        return hashlib.sha256(path.read_bytes()).hexdigest() == digest
