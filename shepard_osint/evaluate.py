"""Measure and improve the harness without training on anyone's data.

Three loops, all of which keep personal data inside engagement databases and
write only weights, site names and metrics to SHEPARD_OSINT_HOME:

* `tune`   -- refit the resolver's log-odds weights from analyst labels across
              engagement DBs. Logistic regression, L2-regularised toward the current
              weights, accepted only if k-fold cross-validated log-loss improves.
* `bench`  -- run a canary persona (a consenting test identity with a known
              footprint) end to end and measure recall, namesake false positives
              and calibration. Optionally labels the run so it feeds `tune`.
* `health` -- run Maigret on random never-registered usernames; sites that claim
              them are false-positive generators and get down-weighted.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import random
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .config import DEFAULT_WEIGHTS, append_history, bound_weights, home, load_site_trust, load_weights, write_json
from .db import INCOMPLETE_STATUSES, Store
from .resolve import sigmoid

FEATURES = [k for k in DEFAULT_WEIGHTS if k != "bias"]
POSITIVE, NEGATIVE = {"confirmed"}, {"rejected", "namesake"}


# ---- data -------------------------------------------------------------------
def dataset(db_paths: list[Path]) -> list[tuple[dict[str, float], int]]:
    """(features, label) for every analyst-labelled, non-seed entity across engagements."""
    rows = []
    for path in db_paths:
        store = Store(path)
        try:
            for r in store.conn.execute(
                "SELECT e.features, l.verdict FROM entity e JOIN label l ON l.entity_id=e.id "
                "WHERE e.is_subject=0 AND e.merged_into IS NULL AND e.features IS NOT NULL"):
                data = json.loads(r["features"])
                if r["verdict"] in POSITIVE | NEGATIVE and isinstance(data.get("x"), dict):
                    rows.append(({k: float(v) for k, v in data["x"].items()}, int(r["verdict"] in POSITIVE)))
        finally:
            store.close()
    return rows


def predict(w: dict[str, float], x: dict[str, float]) -> float:
    return sigmoid(w.get("bias", 0.0) + sum(w.get(k, 0.0) * v for k, v in x.items()))


# ---- metrics ----------------------------------------------------------------
def metrics(rows, w: dict[str, float], threshold: float = 0.7, bins: int = 10) -> dict:
    if not rows:
        return {"n": 0}
    eps = 1e-6
    ps = [predict(w, x) for x, _ in rows]
    ys = [y for _, y in rows]
    n = len(rows)
    brier = sum((p - y) ** 2 for p, y in zip(ps, ys)) / n
    logloss = -sum(y * math.log(max(p, eps)) + (1 - y) * math.log(max(1 - p, eps)) for p, y in zip(ps, ys)) / n
    # Expected calibration error: does "0.8" mean right 80% of the time?
    ece = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(ps) if lo <= p < hi or (b == bins - 1 and p == 1.0)]
        if idx:
            ece += len(idx) / n * abs(sum(ps[i] for i in idx) / len(idx) - sum(ys[i] for i in idx) / len(idx))
    tp = sum(1 for p, y in zip(ps, ys) if p >= threshold and y)
    fp = sum(1 for p, y in zip(ps, ys) if p >= threshold and not y)
    fn = sum(1 for p, y in zip(ps, ys) if p < threshold and y)
    return {
        "n": n, "positives": sum(ys), "brier": round(brier, 4), "logloss": round(logloss, 4), "ece": round(ece, 4),
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        # Of everything reported as the principal's, how much was someone else's: the namesake rate.
        "false_attribution_rate": round(fp / (tp + fp), 4) if tp + fp else None,
    }


# ---- fitting ----------------------------------------------------------------
def fit(rows, init: dict[str, float], l2: float = 1.0, iters: int = 1500, lr: float = 0.1) -> dict[str, float]:
    """Logistic regression by gradient descent, regularised toward `init` (the prior weights),
    so a handful of labels nudges the model instead of overturning it."""
    keys = ["bias"] + FEATURES
    w = {k: init.get(k, 0.0) for k in keys}
    n = len(rows)
    if n == 0:
        return w
    for _ in range(iters):
        grad = {k: 0.0 for k in keys}
        for x, y in rows:
            err = predict(w, x) - y
            grad["bias"] += err
            for k, v in x.items():
                if k in grad:
                    grad[k] += err * v
        for k in keys:
            w[k] -= lr * (grad[k] / n + l2 / n * (w[k] - init.get(k, 0.0)))
        bound_weights(w)
    return {k: round(v, 4) for k, v in w.items()}


def cross_validate(rows, w0: dict[str, float], folds: int = 5, seed: int = 0, **fit_kw) -> dict:
    idx = list(range(len(rows)))
    random.Random(seed).shuffle(idx)
    folds = max(2, min(folds, len(rows)))
    base = fitted = 0.0
    for f in range(folds):
        test = [rows[i] for i in idx[f::folds]]
        train = [rows[i] for j, i in enumerate(idx) if j % folds != f]
        w = fit(train, w0, **fit_kw)
        base += metrics(test, w0)["logloss"] * len(test)
        fitted += metrics(test, w)["logloss"] * len(test)
    return {"folds": folds, "current_logloss": round(base / len(rows), 4), "fitted_logloss": round(fitted / len(rows), 4)}


def tune(db_paths: list[Path], min_labels: int = 20, margin: float = 0.005, dry_run: bool = False) -> dict:
    rows = dataset(db_paths)
    w0 = load_weights()
    report = {"labels": len(rows), "positives": sum(y for _, y in rows), "accepted": False}
    if len(rows) < min_labels or report["positives"] in (0, len(rows)):
        report["reason"] = (f"need >= {min_labels} labels with both confirmed and rejected/namesake examples "
                            f"(have {len(rows)}, {report['positives']} confirmed)")
        return report
    cv = cross_validate(rows, w0)
    report["cv"] = cv
    w1 = fit(rows, w0)
    report["before"], report["after"] = metrics(rows, w0), metrics(rows, w1)
    if cv["fitted_logloss"] < cv["current_logloss"] - margin:
        report["accepted"] = True
        report["weights"] = w1
        if not dry_run:
            write_json(home() / "weights.json", {
                "weights": w1, "trained_on": len(rows), "cv": cv,
                "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    else:
        report["reason"] = "cross-validated log-loss did not improve enough; weights unchanged"
    if not dry_run:
        append_history({"kind": "tune", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        **{k: report[k] for k in ("labels", "positives", "accepted", "cv")}})
    return report


# ---- canary benchmark ---------------------------------------------------------
def load_persona(path: Path) -> dict:
    p = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("name", "consent", "seeds"):
        if key not in p:
            raise ValueError(f"persona file is missing '{key}'")
    consent = Path(p["consent"])
    if not consent.is_absolute():
        consent = Path(path).parent / consent
    p["consent"] = consent
    return p


async def bench(persona_path: Path, collectors, cfg, workdir: Path | None = None,
                keep_db: Path | None = None, skipped: dict | None = None, llm=None) -> dict:
    """Run a canary persona end to end and score it against its known footprint."""
    from .engine import Engine, evidence_dir_for
    from .evidence import EvidenceStore
    from .models import EntityType, canonicalize

    persona = load_persona(persona_path)
    with tempfile.TemporaryDirectory(dir=workdir) as tmp:
        db = Path(keep_db) if keep_db else Path(tmp) / "bench.db"
        if db.exists():
            raise RuntimeError(f"{db} already exists")
        store = Store(db)
        try:
            store.create_engagement(persona["name"], persona["consent"], 1)
            eng = Engine(store, EvidenceStore(evidence_dir_for(db)), collectors, cfg, skipped, llm=llm)
            kinds = {"email": EntityType.EMAIL, "phone": EntityType.PHONE, "username": EntityType.USERNAME,
                     "domain": EntityType.DOMAIN, "name": EntityType.PERSON, "address": EntityType.ADDRESS}
            for flag, values in persona["seeds"].items():
                if flag not in kinds:
                    raise ValueError(f"persona seed type {flag!r} unknown; use one of {', '.join(kinds)}")
                etype = kinds[flag]
                for v in values:
                    eng.seed(etype, v)
            started = datetime.now(timezone.utc)
            counts = await eng.run()
            elapsed = (datetime.now(timezone.utc) - started).total_seconds()

            def lookup(item):
                etype = EntityType(item["type"])
                return store.conn.execute("SELECT * FROM entity WHERE etype=? AND value=? AND merged_into IS NULL",
                                          (etype.value, canonicalize(etype, item["value"]))).fetchone()

            expected = [lookup(i) for i in persona.get("expected", [])]
            negatives = [lookup(i) for i in persona.get("negatives", [])]
            t = cfg.threshold
            found = [e for e in expected if e is not None]
            result = {
                "persona_sha256": hashlib.sha256(Path(persona_path).read_bytes()).hexdigest()[:16],
                "expected": len(expected), "found_any": len(found),
                "recall_at_threshold": round(sum(e["confidence"] >= t for e in found) / len(expected), 4)
                if expected else None,
                "namesakes": len(negatives),
                "namesakes_reported": sum(1 for e in negatives if e is not None and e["confidence"] >= t),
                "tasks": counts, "spend_usd": round(store.spend(), 4), "seconds": round(elapsed, 1),
                "collectors": sorted(eng.collectors), "collectors_not_run": sorted(skipped or {}),
                "incomplete": bool({s for s in INCOMPLETE_STATUSES if counts.get(s)} or skipped
                                   or eng.llm_incomplete()),
            }
            # Known truth becomes labels, so a kept bench DB is training data for `tune`.
            for e in found:
                store.set_label(e["id"], "confirmed", "canary: expected", "bench")
            for e in negatives:
                if e is not None:
                    store.set_label(e["id"], "namesake", "canary: known namesake", "bench")
            rows = []  # calibration over every entity this run could be checked against
            for r in store.conn.execute(
                    "SELECT e.features, l.verdict FROM entity e JOIN label l ON l.entity_id=e.id "
                    "WHERE e.is_subject=0 AND e.features IS NOT NULL"):
                x = json.loads(r["features"]).get("x")
                if isinstance(x, dict):
                    rows.append((x, int(r["verdict"] == "confirmed")))
            result["calibration"] = metrics(rows, eng.resolver.weights, t)
        finally:
            store.close()
    append_history({"kind": "bench", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **{
        k: v for k, v in result.items() if k != "tasks"}})
    return result


# ---- site health ----------------------------------------------------------------
async def health(maigret, samples: int = 2) -> dict:
    """Run maigret on random usernames nobody has registered. Any site claiming one is
    reporting false positives; its claims are down-weighted by the resolver."""
    trust = load_site_trust()
    flagged: set[str] = set()
    checked_total = inconclusive = 0
    from .collectors.maigret import claimed_sites
    for _ in range(samples):
        username = "zq" + secrets.token_hex(6)
        data, _, _ = await maigret.fetch_report(username)
        claimed = claimed_sites(data)
        sample_checked = sample_bad = 0
        for site, info in data.items():
            if not isinstance(info, dict):
                continue
            state = (info.get("status") or {}).get("status") if isinstance(info.get("status"), dict) else None
            if state not in ("Claimed", "Available"):
                sample_bad += 1  # errored/blocked: says nothing about reliability
                continue
            t = trust.setdefault(site, {"checks": 0, "fp": 0})
            t["checks"] += 1
            t["fp"] += int(site in claimed)
            sample_checked += 1
        if sample_checked == 0 or sample_bad > sample_checked:
            raise RuntimeError(f"health sample inconclusive: {sample_bad} sites errored, {sample_checked} answered "
                               "(network problem?); site trust left unchanged")
        checked_total += sample_checked
        inconclusive += sample_bad
        flagged |= claimed
    write_json(home() / "site_trust.json", trust)
    from .config import unreliable_sites
    out = {"samples": samples, "site_checks": checked_total, "inconclusive_checks": inconclusive,
           "claimed_random_username": sorted(flagged),
           "unreliable_total": len(unreliable_sites(trust))}
    append_history({"kind": "health", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "samples": samples, "flagged": len(flagged), "unreliable_total": out["unreliable_total"]})
    return out


def run_async(coro):
    return asyncio.run(coro)
