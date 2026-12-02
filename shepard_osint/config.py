"""Learned, engagement-independent state: resolver weights and site reliability.

Lives in SHEPARD_OSINT_HOME (default ~/.shepard-osint). Nothing here may contain
personal data: only feature weights, metrics, and site names. Engagement data stays
in the per-engagement database so that `purge` really removes it.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

# log-odds weights for the resolver (see resolve.py). Hand-set defaults; `tune` refits
# them from analyst labels and only replaces them when cross-validation improves.
DEFAULT_WEIGHTS: dict[str, float] = {
    "bias": 0.0,
    "prior_logit": 1.0,          # chain confidence (parent x hit), as log-odds
    "sources": 0.8,              # each extra independent collector that produced it (max 3)
    "paths": 0.7,                # each extra trusted parent entity it was reached from (max 3)
    "backlink_to_subject": 2.5,  # something found ON it is a seed/confirmed selector
    "name_match": 1.5,           # profile/person name matches the principal (0.5 = surname only)
    "name_mismatch": -2.0,       # a full name that shares nothing with the principal's
    "location_match": 1.0,       # profile location overlaps a seed/confirmed address
    "username_rarity": 1.0,      # centred on 0: rare handles are less likely to be shared
    "same_image": 2.0,           # identical avatar content to an anchored account
    "similar_match": -1.5,       # maigret fuzzy "similar username" result
    "site_unreliable": -1.5,     # site flagged by `health` as claiming random usernames
    "llm_adjudication": 0.8,     # LLM resolver verdict, -2 (strong against) .. +2 (strong for)
    "skeptic_doubt": -1.2,       # LLM skeptic found a plausible innocent/namesake explanation
}


def home() -> Path:
    return Path(os.environ.get("SHEPARD_OSINT_HOME") or Path.home() / ".shepard-osint")


def _read(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except ValueError as e:
        raise ValueError(f"{path} is not valid JSON: {e}") from e


def write_json(path: Path, data) -> None:
    """Atomic write so a crash never leaves half a weights file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def load_weights() -> dict[str, float]:
    saved = _read(home() / "weights.json", {})
    w = dict(DEFAULT_WEIGHTS)
    w.update({k: float(v) for k, v in (saved.get("weights") or {}).items() if k in DEFAULT_WEIGHTS})
    return w


def load_site_trust() -> dict[str, dict]:
    return _read(home() / "site_trust.json", {})


def unreliable_sites(trust: dict[str, dict] | None = None, min_checks: int = 2, max_fp: float = 0.5) -> set[str]:
    trust = load_site_trust() if trust is None else trust
    return {s for s, t in trust.items()
            if t.get("checks", 0) >= min_checks and t.get("fp", 0) / t["checks"] >= max_fp}


def append_history(record: dict) -> None:
    path = home() / "history.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
