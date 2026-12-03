"""Local live UI: a web view of one engagement that updates as runs and agent sessions write to it,
and where the analyst labels findings (confirm / false positive) and retrains the scoring.

Security model (it shows personal data):
  * binds to 127.0.0.1 only;
  * every API/event request needs a random per-session token (in the URL it prints/opens);
  * the Host header must be the loopback address, which defeats DNS-rebinding pages;
  * reads use a read-only SQLite connection (`mode=ro`). The only writes are analyst labels and
    retraining, via POST requests that must carry the token in a header (never the URL), come from the
    page's own origin and send JSON, so no other web page or form can trigger them;
  * strict Content-Security-Policy; the page renders scraped values as text, never as HTML.
"""
from __future__ import annotations

import hmac
import json
import mimetypes
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from ..db import SCHEMA_VERSION, Store
from ..resolve import explain
from ..risk import assess_risks
from ..sources import CATEGORIES, entity_category, observation_category, source_icon

UI_VERDICTS = ("confirmed", "rejected", "namesake", "unsure")
MAX_BODY = 4096

STATIC = Path(__file__).parent / "static"
# Everything is served from here (cytoscape 3.28.1 is bundled, MIT): no third-party script can run.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class ReadOnlyStore(Store):
    """Store whose connection cannot write (and never creates or migrates a schema)."""

    def __init__(self, path):
        self.path = Path(path)
        uri = "file:" + quote(self.path.resolve().as_posix(), safe="/:") + "?mode=ro"
        self.conn = sqlite3.connect(uri, uri=True, timeout=10, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            self.conn.close()
            raise RuntimeError(f"{self.path} uses schema v{version}; this UI needs v{SCHEMA_VERSION}")


def _threshold(store: Store) -> float:
    run = store.last_run()
    try:
        return float(json.loads(run["config"]).get("threshold", 0.7)) if run else 0.7
    except (ValueError, TypeError):
        return 0.7


# ---- data views -------------------------------------------------------------
def graph(store: Store) -> dict:
    eng = store.engagement()
    t = _threshold(store)
    labels = store.labels()
    assoc = {a["id"]: a for a in store.associates()}
    obs: dict[str, list] = {}
    for o in store.conn.execute("SELECT output_entity, collector, source_url FROM observation ORDER BY retrieved_at"):
        obs.setdefault(o["output_entity"], []).append(o)
    nodes = []
    for e in store.entities():
        a = assoc.get(e["associate_id"]) if e["associate_id"] else None
        primary, cats = entity_category(e, obs.get(e["id"], []), a)
        verdict = labels.get(e["id"])
        attributed = bool(not e["is_third_party"] and verdict not in ("rejected", "namesake")
                          and (e["is_subject"] or verdict == "confirmed" or e["confidence"] >= t))
        nodes.append({
            **source_icon(e, obs.get(e["id"], [])),
            "low": bool(not attributed and not e["is_third_party"] and verdict not in ("rejected", "namesake")),
            "id": e["id"], "type": e["etype"], "value": e["value"][:300], "confidence": round(e["confidence"], 3),
            "hop": e["depth"], "seed": bool(e["is_subject"]), "third_party": bool(e["is_third_party"]),
            "unverified": bool(e["unverified"]), "label": verdict, "category": primary, "categories": cats,
            "associate": {"name": a["name"], "relationship": a["relationship"]} if a else None,
            "attributed": attributed,
            "pivot": e["pivot_status"], "first_seen": e["first_seen"], "why": explain(e["features"]),
        })
    live = {n["id"] for n in nodes}
    edges = []
    for l in store.conn.execute(
            "SELECT l.id, l.src, l.dst, l.rel, l.confidence, o.collector, o.source_url, e.value AS dst_value "
            "FROM link l LEFT JOIN observation o ON o.id=l.observation_id JOIN entity e ON e.id=l.dst"):
        if l["src"] in live and l["dst"] in live:
            edges.append({"id": l["id"], "source": l["src"], "target": l["dst"], "rel": l["rel"],
                          "collector": l["collector"] or "",
                          "category": observation_category(l["collector"] or "", l["source_url"], l["dst_value"]),
                          "confidence": round(l["confidence"], 3)})
    return {
        "engagement": {"principal": eng["principal_name"], "id": eng["id"], "retention_until": eng["retention_until"],
                       "closed": bool(eng["closed_at"])} if eng else None,
        "threshold": t, "spend": round(store.spend(), 4), "tasks": store.task_counts(),
        "categories": {k: {"label": v[0], "color": v[1]} for k, v in CATEGORIES.items()},
        "nodes": nodes, "edges": edges,
    }


def entity_detail(store: Store, eid: str) -> dict:
    e = store.resolve_ref(eid)
    feats = json.loads(e["features"] or "{}")
    a = None
    if e["associate_id"]:
        row = store.conn.execute("SELECT * FROM associate WHERE id=?", (e["associate_id"],)).fetchone()
        a = {"name": row["name"], "relationship": row["relationship"], "basis": row["basis"], "set_by": row["set_by"]}
    return {
        "id": e["id"], "type": e["etype"], "value": e["value"], "confidence": round(e["confidence"], 3),
        "hop": e["depth"], "seed": bool(e["is_subject"]), "third_party": bool(e["is_third_party"]),
        "unverified": bool(e["unverified"]), "label": store.label(e["id"]), "associate": a,
        "pivot": e["pivot_status"], "first_seen": e["first_seen"], "last_seen": e["last_seen"],
        "contributions": feats.get("contrib") or {},
        "chain": [{"type": c["etype"], "value": c["value"][:200], "via": how} for c, how in store.chain(e["id"])],
        "observations": [{"collector": o["collector"], "category": observation_category(o["collector"], o["source_url"],
                                                                                       e["value"]),
                          "url": o["source_url"], "at": o["retrieved_at"][:19], "raw": (o["raw_json"] or "")[:600],
                          "evidence": o["evidence_sha256"]} for o in store.observations(e["id"])][:40],
        "found_on_it": [{"id": n["id"], "rel": n["rel"], "type": n["etype"], "value": n["value"][:200]}
                        for n in store.neighbors(e["id"], "out")][:80],
        "reached_from": [{"id": n["id"], "rel": n["rel"], "type": n["etype"], "value": n["value"][:200]}
                         for n in store.neighbors(e["id"], "in")][:30],
        "assessments": {r: store.latest_assessment(e["id"], r) for r in ("resolver", "skeptic")},
        "face": _face(store, e),
        "tasks": [{"source": t["collector"], "status": t["status"], "finished": (t["finished_at"] or "")[:19]}
                  for t in store.conn.execute("SELECT * FROM task WHERE entity_id=?", (e["id"],))],
    }


def _face(store: Store, e) -> dict | None:
    from .. import faces
    m = faces.similarity_for(store, e)
    if m is None:
        return None
    sim, n = m
    return {"similarity": round(sim, 3), "faces": n, "match": sim >= faces.MATCH,
            "strong": faces.feature(m) == 1.0, "threshold": faces.STRONG}


def overview(store: Store) -> dict:
    t = _threshold(store)
    run = store.last_run()
    result = json.loads(run["result"]) if run and run["result"] else {}
    cov: dict[str, dict] = {}
    for r in store.conn.execute("SELECT collector, status, COUNT(*) n FROM task GROUP BY collector, status"):
        cov.setdefault(r["collector"], {})[r["status"]] = r["n"]
    names = {e["id"]: e for e in store.entities()}
    risks = [{"severity": r.severity, "title": r.title, "detail": r.detail, "remediation": r.remediation,
              "entities": [{"id": x, "type": names[x]["etype"], "value": names[x]["value"][:120]}
                           for x in r.entities if x in names][:12]} for r in assess_risks(store, t)]
    labels = store.labels()
    review = sorted((e for e in names.values() if not e["is_subject"] and e["id"] not in labels
                     and not e["is_third_party"] and 0.3 <= e["confidence"] < 0.95 and e["etype"] != "Query"),
                    key=lambda e: abs(e["confidence"] - t))[:15]
    activity = [{"at": o["retrieved_at"][:19], "collector": o["collector"],
                 "category": observation_category(o["collector"], o["source_url"], o["value"]),
                 "type": o["etype"], "value": o["value"][:120], "id": o["output_entity"]}
                for o in store.conn.execute(
                    "SELECT o.*, e.etype, e.value FROM observation o JOIN entity e ON e.id=o.output_entity "
                    "ORDER BY o.retrieved_at DESC LIMIT 40")]
    return {
        "risks": risks,
        "associates": [{"id": a["id"], "name": a["name"], "relationship": a["relationship"],
                        "selectors": a["selectors"], "basis": a["basis"], "set_by": a["set_by"]}
                       for a in store.associates()],
        "coverage": {"by_source": cov, "not_run": json.loads(run["collectors_skipped"]) if run else {},
                     "limitations": result.get("limitations") or {},
                     "last_run": {"started": run["started_at"][:19], "finished": (run["finished_at"] or "")[:19],
                                  "mode": result.get("mode") or ("agent" if "agent" in (run["config"] or "")
                                                                 else "batch")} if run else None},
        "review": [{"id": e["id"], "type": e["etype"], "value": e["value"][:160], "confidence": round(e["confidence"], 3),
                    "why": explain(e["features"])} for e in review],
        "activity": activity,
        "training": training(store),
    }


def training(store: Store) -> dict:
    """Label counts for this engagement and the state of the learned scoring weights."""
    from ..config import _read, home
    counts = {v: 0 for v in UI_VERDICTS}
    for v in store.labels().values():
        counts[v] = counts.get(v, 0) + 1
    saved = _read(home() / "weights.json", {})
    last = None
    try:
        for line in (home() / "history.jsonl").read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            if rec.get("kind") == "tune":
                last = rec
    except (OSError, ValueError):
        pass
    return {"labels": counts, "usable": counts["confirmed"] + counts["rejected"] + counts["namesake"],
            "needed": 20, "weights_trained_on": saved.get("trained_on"), "weights_updated": saved.get("updated_at"),
            "last_tune": last}


# ---- HTTP ---------------------------------------------------------------------
class UIServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, db: Path, port: int = 0, token: str | None = None):
        self.db = Path(db)
        ReadOnlyStore(self.db).close()  # fail fast on a bad or old database
        self.token = token or secrets.token_urlsafe(18)
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?t={self.token}"

    def handle_error(self, request, client_address):
        import sys
        if isinstance(sys.exception(), (ConnectionError, TimeoutError)):
            return  # browser closed a tab or reloaded mid-stream: not an error
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server: UIServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the terminal quiet (and tokens out of logs)
        pass

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, default=str).encode(), "application/json; charset=utf-8")

    def _authorised(self, q: dict) -> bool:
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            return False
        given = (q.get("t") or [""])[0] or self.headers.get("X-Token", "")
        return hmac.compare_digest(given.encode("utf-8", "replace"), self.server.token.encode())

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        path = parts.path
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            return self._send(421, b"wrong host", "text/plain")
        if path in ("/", "/index.html", "/app.js", "/app.css", "/cytoscape.min.js", "/brand-icons.json"):
            f = STATIC / ("index.html" if path in ("/", "/index.html") else path[1:])
            ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
            return self._send(200, f.read_bytes(), f"{ctype}; charset=utf-8")
        if not self._authorised(q):
            return self._json({"error": "unauthorised"}, 403)
        if path == "/events":
            return self._events()
        try:
            store = ReadOnlyStore(self.server.db)
        except (sqlite3.Error, RuntimeError) as e:
            return self._json({"error": str(e)}, 503)
        try:
            if path == "/api/graph":
                return self._json(graph(store))
            if path == "/api/overview":
                return self._json(overview(store))
            if path == "/api/entity":
                return self._json(entity_detail(store, (q.get("id") or [""])[0]))
            return self._json({"error": "not found"}, 404)
        except ValueError as e:
            return self._json({"error": str(e)}, 404)
        except sqlite3.OperationalError as e:  # e.g. a writer holds the database briefly
            return self._json({"error": f"busy: {e}"}, 503)
        finally:
            store.close()

    def do_POST(self):
        """Analyst actions: label an entity, or retrain the scoring weights from the labels."""
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            return self._send(421, b"wrong host", "text/plain")
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in self.server.allowed_hosts}:
            return self._json({"error": "cross-origin request refused"}, 403)
        token = self.headers.get("X-Token", "")  # header only: a link or form can never carry it
        if not hmac.compare_digest(token.encode("utf-8", "replace"), self.server.token.encode()):
            return self._json({"error": "unauthorised"}, 403)
        if not (self.headers.get("Content-Type", "").split(";")[0].strip() == "application/json"):
            return self._json({"error": "JSON body required"}, 415)
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self._json({"error": "bad request size"}, 413)
        try:
            body = json.loads(self.rfile.read(n))
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
        except ValueError as e:
            return self._json({"error": f"bad JSON: {e}"}, 400)
        path = urlsplit(self.path).path
        try:
            if path == "/api/label":
                return self._json(apply_label(self.server.db, body))
            if path == "/api/retrain":
                return self._json(retrain(self.server.db))
            return self._json({"error": "not found"}, 404)
        except ValueError as e:
            return self._json({"error": str(e)}, 400)
        except sqlite3.OperationalError as e:
            return self._json({"error": f"busy, try again: {e}"}, 503)

    def _events(self):
        """Server-sent events: a 'change' whenever another process commits to the engagement."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            store = ReadOnlyStore(self.server.db)
        except (sqlite3.Error, RuntimeError):
            return
        last, beat = None, 0.0
        try:
            while True:
                try:
                    v = store.conn.execute("PRAGMA data_version").fetchone()[0]
                    sig = (v, Path(str(self.server.db) + ".lock").exists())
                except sqlite3.OperationalError:
                    sig = last
                if sig != last:
                    last = sig
                    self.wfile.write(f"event: change\ndata: {json.dumps({'running': sig[1]})}\n\n".encode())
                    self.wfile.flush()
                elif time.monotonic() - beat > 15:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    beat = time.monotonic()
                time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            store.close()


def _rescore(store: Store) -> None:
    from ..config import load_weights
    from ..resolve import Resolver
    Resolver(store, load_weights()).rescore_all()


def _background_face_pass(db: Path) -> None:
    """Face matching after a label, off the request thread, on its own connection. The UI's live
    updates show the rescored items when it commits."""
    import logging
    from .. import faces
    from ..engine import evidence_dir_for
    from ..evidence import EvidenceStore
    store = Store(db)
    try:
        res = faces.face_pass(store, EvidenceStore(evidence_dir_for(db)))
        if res.get("compared") or res.get("cleared"):
            _rescore(store)
    except Exception as e:
        logging.getLogger("shepard_osint").warning("face matching after a label failed: %s", e)
    finally:
        store.close()


def apply_label(db: Path, body: dict) -> dict:
    """Record an analyst verdict from the UI and rescore. A running agent session keeps working: the
    label is a small committed write, and the harness reads labels whenever it scores or pivots."""
    eid, verdict = str(body.get("id") or ""), str(body.get("verdict") or "")
    note = body.get("note")
    if verdict not in UI_VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(UI_VERDICTS)}")
    if note is not None and (not isinstance(note, str) or len(note) > 500):
        raise ValueError("note must be text of at most 500 characters")
    store = Store(db)
    try:
        ent = store.resolve_ref(eid)
        if ent["is_subject"] and verdict != "confirmed":
            raise ValueError("seeds are the principal's by definition and cannot be flagged")
        store.set_label(ent["id"], verdict, note or None, "ui")
        _rescore(store)
        if verdict in ("confirmed", "rejected", "namesake"):  # references may have changed
            from .. import faces
            if faces.available(store)[0]:
                threading.Thread(target=_background_face_pass, args=(Path(db),), daemon=True).start()
        row = store.entity(ent["id"])
        return {"id": ent["id"], "verdict": verdict, "confidence": round(row["confidence"], 3),
                "training": training(store)}
    finally:
        store.close()


def retrain(db: Path) -> dict:
    """Refit the scoring weights from this engagement's labels (accepted only if cross-validation
    improves), then rescore with whatever weights are now in force."""
    from ..evaluate import tune
    report = tune([db])
    store = Store(db)
    try:
        if report.get("accepted"):
            _rescore(store)
        out = {k: report.get(k) for k in ("labels", "positives", "accepted", "reason", "cv")}
        out["training"] = training(store)
        return out
    finally:
        store.close()


def run_ui(db: Path, port: int = 8765, open_browser: bool = True, token: str | None = None) -> None:
    srv = UIServer(db, port, token)
    print(f"Live view of {db.name}: {srv.url}")
    print("Leave this running beside the CLI or an agent session; Ctrl-C to stop. It writes only analyst labels.")
    if open_browser:
        import webbrowser
        threading.Timer(0.5, webbrowser.open, (srv.url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
