"""Evidence manifest, integrity check, change tracking and graph export."""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
from pathlib import Path

from .db import Store
from .evidence import EvidenceStore
from .fsutil import restrict_file


def manifest(store: Store, out: Path) -> dict:
    """Hash-chained manifest of every observation and its evidence. Each entry's hash
    covers the previous one, so removing or editing any entry breaks the chain. If
    OSINT_HARNESS_MANIFEST_KEY is set, the head is also HMAC-signed."""
    eng = store.engagement()
    prev = hashlib.sha256(f"{eng['id']}|{eng['consent_sha256']}".encode()).hexdigest()
    entries = []
    for o in store.conn.execute(
            "SELECT o.*, e.etype, e.value FROM observation o JOIN entity e ON e.id=o.output_entity "
            "ORDER BY o.retrieved_at, o.id"):
        entry = {"observation": o["id"], "collector": o["collector"], "retrieved_at": o["retrieved_at"],
                 "source_url": o["source_url"], "evidence_sha256": o["evidence_sha256"],
                 "entity": f"{o['etype']}:{o['value']}"}
        prev = hashlib.sha256((prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
        entries.append({**entry, "chain": prev})
    doc = {"engagement": eng["id"], "consent_sha256": eng["consent_sha256"], "entries": entries, "head": prev}
    key = os.environ.get("OSINT_HARNESS_MANIFEST_KEY")
    if key:
        doc["head_hmac_sha256"] = hmac.new(key.encode(), prev.encode(), hashlib.sha256).hexdigest()
    out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    restrict_file(out)
    return {"entries": len(entries), "head": prev, "signed": bool(key)}


def verify_evidence(store: Store, evidence: EvidenceStore) -> dict:
    """Re-hash every referenced evidence file."""
    shas = {r[0] for r in store.conn.execute(
        "SELECT DISTINCT evidence_sha256 FROM observation WHERE evidence_sha256 IS NOT NULL")}
    for (note,) in store.conn.execute("SELECT note FROM task WHERE note LIKE '%captures%'"):
        try:
            shas.update(json.loads(note).get("captures") or [])
        except ValueError:
            pass
    shas = sorted(shas)
    missing, corrupt = [], []
    for sha in shas:
        try:
            evidence.get(sha)
        except FileNotFoundError:
            missing.append(sha)
        except ValueError:
            corrupt.append(sha)
    return {"checked": len(shas), "missing": missing, "corrupt": corrupt}


def changes(store: Store) -> dict | None:
    """What the latest run found that earlier runs had not, and what it no longer found.

    'No longer found' is only claimed where the same (input, collector) task actually
    re-ran in the latest run and did not return the entity again."""
    runs = store.runs()
    if len(runs) < 2:
        return None
    last = runs[-1]
    start = last["started_at"]
    new = store.conn.execute(
        "SELECT * FROM entity WHERE merged_into IS NULL AND is_subject=0 AND first_seen >= ? "
        "ORDER BY confidence DESC", (start,)).fetchall()
    gone = store.conn.execute(
        """SELECT DISTINCT e.* FROM observation o
           JOIN task t ON t.entity_id=o.input_entity AND t.collector=o.collector
           JOIN entity e ON e.id=o.output_entity
           WHERE t.finished_at >= ? AND t.status='done' AND e.merged_into IS NULL
             AND o.collector NOT IN ('search', 'planner')  -- ranked/volatile results: absence means little
             AND o.retrieved_at < ?
             AND NOT EXISTS (SELECT 1 FROM observation o2 WHERE o2.output_entity=o.output_entity
                             AND o2.input_entity=o.input_entity AND o2.collector=o.collector
                             AND o2.retrieved_at >= ?)""", (start, start, start)).fetchall()
    return {"since": start, "new": new, "gone": gone}


def _cell(v):
    """Neutralise spreadsheet formulas in scraped values (CSV injection)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def export_graph(store: Store, outdir: Path) -> dict:
    """nodes.csv / edges.csv (Gephi, Maltego import) and graph.json."""
    outdir.mkdir(parents=True, exist_ok=True)
    ents = store.entities()
    labels = store.labels()
    links = store.conn.execute(
        "SELECT l.src, l.dst, l.rel, l.confidence, o.collector FROM link l "
        "LEFT JOIN observation o ON o.id=l.observation_id").fetchall()
    with open(outdir / "nodes.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Id", "Label", "Type", "Confidence", "Hop", "Seed", "ThirdParty", "AnalystLabel",
                    "Associate", "Relationship"])
        assoc = {a["id"]: a for a in store.associates()}
        for e in ents:
            a = assoc.get(e["associate_id"]) if e["associate_id"] else None
            w.writerow([e["id"], _cell(e["value"]), e["etype"], e["confidence"], e["depth"], e["is_subject"],
                        e["is_third_party"], labels.get(e["id"], ""), _cell(a["name"]) if a else "",
                        a["relationship"] if a else ""])
    live = {e["id"] for e in ents}
    with open(outdir / "edges.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Source", "Target", "Label", "Weight", "Collector"])
        for l in links:
            if l["src"] in live and l["dst"] in live:
                w.writerow([l["src"], l["dst"], _cell(l["rel"]), l["confidence"], _cell(l["collector"] or "")])
    graph = {"nodes": [dict(e) for e in ents], "edges": [dict(l) for l in links if l["src"] in live and l["dst"] in live]}
    (outdir / "graph.json").write_text(json.dumps(graph, indent=1, default=str), encoding="utf-8")
    for name in ("nodes.csv", "edges.csv", "graph.json"):
        restrict_file(outdir / name)
    return {"nodes": len(ents), "edges": len(graph["edges"])}
