"""SQLite store: one file per engagement. System of record for the harness."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA_VERSION = 5
ADDITIVE_FROM = {4}  # older schemas this version upgrades in place (new tables only)

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement (
  id TEXT PRIMARY KEY,
  principal_name TEXT NOT NULL,
  consent_path TEXT NOT NULL,
  consent_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  retention_until TEXT,
  closed_at TEXT
);
CREATE TABLE IF NOT EXISTS entity (
  id TEXT PRIMARY KEY,
  etype TEXT NOT NULL,
  value TEXT NOT NULL,
  confidence REAL NOT NULL,           -- P(belongs to the principal), set by the resolver
  prior REAL NOT NULL DEFAULT 0,      -- best chain confidence (parent x hit); resolver input
  features TEXT,                      -- JSON: resolver features, contributions, explanation
  depth INTEGER NOT NULL,             -- fewest hops from any seed
  is_subject INTEGER NOT NULL DEFAULT 0,
  is_third_party INTEGER NOT NULL DEFAULT 0,
  unverified INTEGER NOT NULL DEFAULT 0,  -- only ever seen in scraped content (pages, search, LLM)
  associate_id TEXT REFERENCES associate(id),  -- third party: which associate this selector belongs to
  pivot_status TEXT,                  -- 'scheduled' or the reason it was not pivoted
  merged_into TEXT REFERENCES entity(id),
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(etype, value)
);
CREATE TABLE IF NOT EXISTS observation (
  id TEXT PRIMARY KEY,
  collector TEXT NOT NULL,
  input_entity TEXT REFERENCES entity(id),
  output_entity TEXT REFERENCES entity(id),
  source_url TEXT,
  retrieved_at TEXT NOT NULL,
  evidence_sha256 TEXT,
  raw_json TEXT
);
CREATE TABLE IF NOT EXISTS link (
  id TEXT PRIMARY KEY,
  src TEXT NOT NULL REFERENCES entity(id),
  dst TEXT NOT NULL REFERENCES entity(id),
  rel TEXT NOT NULL,
  confidence REAL NOT NULL,           -- chain confidence at the time of the sighting
  hit_confidence REAL NOT NULL DEFAULT 1.0,  -- the collector's own confidence; priors are recomputed from it
  observation_id TEXT REFERENCES observation(id),
  UNIQUE(src, dst, rel)
);
CREATE TABLE IF NOT EXISTS task (
  id TEXT PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entity(id),
  collector TEXT NOT NULL,
  depth INTEGER NOT NULL,
  status TEXT NOT NULL,  -- queued, running, done, partial, error, skipped_budget, skipped_policy
  priority REAL NOT NULL DEFAULT 0,  -- best-first order: expected value / cost, plus planner boost
  boost REAL NOT NULL DEFAULT 0,     -- planner adjustment, kept across priority recomputes
  cost_usd REAL NOT NULL DEFAULT 0,
  hits INTEGER,
  note TEXT,             -- JSON: warnings and collector stats (e.g. truncation, site errors)
  error TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  UNIQUE(entity_id, collector)
);
CREATE TABLE IF NOT EXISTS run (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  config TEXT NOT NULL,              -- JSON EngineConfig
  collectors_loaded TEXT NOT NULL,   -- JSON list
  collectors_skipped TEXT NOT NULL,  -- JSON {name: reason}
  result TEXT                        -- JSON task counts at end of run
);
CREATE TABLE IF NOT EXISTS associate (   -- a third party related to the principal: logged, never expanded
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,                   -- as written in the source, e.g. "John Doe"
  name_key TEXT NOT NULL UNIQUE,        -- normalised for grouping
  relationship TEXT NOT NULL,           -- models.RELATIONSHIPS
  basis TEXT,                           -- why we think so: collector, relation text, quote
  set_by TEXT NOT NULL DEFAULT 'auto',  -- 'auto' (collector) or 'analyst'
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS label (     -- analyst ground truth; also the training signal for `tune`
  entity_id TEXT PRIMARY KEY REFERENCES entity(id),
  verdict TEXT NOT NULL CHECK (verdict IN ('confirmed','rejected','namesake','unsure')),
  note TEXT,
  analyst TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS biometric_consent (   -- separate written consent for face matching
  engagement_id TEXT PRIMARY KEY REFERENCES engagement(id),
  document_path TEXT NOT NULL,
  document_sha256 TEXT NOT NULL,
  granted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS face_match (   -- best similarity to the principal's reference faces; no templates
  image_id TEXT PRIMARY KEY REFERENCES entity(id),
  ref_image_id TEXT,
  similarity REAL,
  faces INTEGER NOT NULL DEFAULT 0,
  ref_set TEXT NOT NULL,
  computed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessment (   -- LLM resolver / skeptic / planner outputs
  id TEXT PRIMARY KEY,
  entity_id TEXT REFERENCES entity(id),
  role TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_version TEXT NOT NULL,
  output_json TEXT NOT NULL,
  cost_usd REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_link_dst ON link(dst);
CREATE INDEX IF NOT EXISTS idx_link_src ON link(src);
CREATE INDEX IF NOT EXISTS idx_obs_out ON observation(output_entity);
CREATE INDEX IF NOT EXISTS idx_obs_collector ON observation(collector);
CREATE INDEX IF NOT EXISTS idx_task_status ON task(status, priority);
CREATE INDEX IF NOT EXISTS idx_assess_entity ON assessment(entity_id, role);
CREATE INDEX IF NOT EXISTS idx_entity_associate ON entity(associate_id);
"""

INCOMPLETE_STATUSES = ("queued", "running", "partial", "error", "skipped_budget")
VERDICTS = ("confirmed", "rejected", "namesake", "unsure")


def now() -> str:
    # Microseconds keep first_seen/last_seen comparable with run start times (monitoring diffs).
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA foreign_keys = ON")
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            has_tables = self.conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
            if has_tables and version != SCHEMA_VERSION and version not in ADDITIVE_FROM:
                raise RuntimeError(
                    f"{self.path} uses schema v{version}; this harness needs v{SCHEMA_VERSION}. "
                    "Re-create the engagement database."
                )
            # Version first: a crash mid-create leaves a current-version DB that CREATE IF NOT EXISTS completes.
            self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self.conn.executescript(SCHEMA)
            self.conn.commit()
        except BaseException:
            self.conn.close()
            raise

    def close(self) -> None:
        self.conn.close()

    # ---- engagement / consent gate ------------------------------------
    def create_engagement(self, principal: str, consent_path: Path, retention_days: int) -> str:
        if self.engagement():
            raise RuntimeError("This database already holds an engagement.")
        if retention_days < 1:
            raise ValueError("retention_days must be at least 1")
        consent_path = Path(consent_path).resolve()
        if not consent_path.is_file():
            raise FileNotFoundError(f"Consent document not found: {consent_path}")
        eid = str(uuid.uuid4())
        retention = (datetime.now(timezone.utc) + timedelta(days=retention_days)).isoformat(timespec="seconds")
        self.conn.execute(
            "INSERT INTO engagement VALUES (?,?,?,?,?,?,NULL)",
            (eid, principal, str(consent_path), sha256_file(consent_path), now(), retention),
        )
        self.conn.commit()
        return eid

    def close_engagement(self) -> None:
        self.conn.execute("UPDATE engagement SET closed_at=? WHERE closed_at IS NULL", (now(),))
        self.conn.commit()

    def retention_expired(self) -> bool:
        eng = self.engagement()
        return bool(eng and eng["retention_until"] and now() > eng["retention_until"])

    def engagement(self) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM engagement").fetchone()

    def verify_consent(self) -> None:
        """Refuse to collect unless the consent document is present and unchanged,
        and the engagement is open and inside its retention window."""
        eng = self.engagement()
        if not eng:
            raise RuntimeError("No engagement. Run `init` with a consent document first.")
        if eng["closed_at"]:
            raise RuntimeError("Engagement is closed.")
        if eng["retention_until"] and now() > eng["retention_until"]:
            raise RuntimeError("Engagement is past its retention date; purge it instead of collecting.")
        p = Path(eng["consent_path"])
        if not p.is_file():
            raise RuntimeError(f"Consent document missing: {p}")
        if sha256_file(p) != eng["consent_sha256"]:
            raise RuntimeError("Consent document has changed since the engagement was created.")

    # ---- entities -----------------------------------------------------
    def upsert_entity(self, etype: str, value: str, prior: float, depth: int,
                      is_subject: bool = False, is_third_party: bool = False,
                      unverified: bool = False) -> tuple[str, bool]:
        """Insert or update an entity. `prior` is this sighting's chain confidence; the
        resolver combines priors with evidence into `confidence` afterwards.
        A value merged into another entity resolves to the survivor."""
        row = self.conn.execute("SELECT id, merged_into FROM entity WHERE etype=? AND value=?",
                                (etype, value)).fetchone()
        ts = now()
        if row:
            eid, seen = row["id"], set()
            while row["merged_into"] and eid not in seen:  # sightings go to the surviving entity
                seen.add(eid)
                eid = row["merged_into"]
                row = self.conn.execute("SELECT id, merged_into FROM entity WHERE id=?", (eid,)).fetchone()
            # Prior only ratchets up here (the resolver recomputes it from current parent scores),
            # depth only down. Third-party is sticky: any third-party sighting flags it, the
            # conservative choice for consent. Seeds and analyst-confirmed entities are exempt.
            # Unverified only clears: one sighting from a non-content source verifies it.
            s = int(is_subject)
            anchor = ("(MAX(is_subject, ?)=1 OR EXISTS (SELECT 1 FROM label WHERE label.entity_id=entity.id "
                      "AND verdict='confirmed'))")
            self.conn.execute(
                "UPDATE entity SET prior=MAX(prior, ?), depth=MIN(depth, ?), last_seen=?, "
                "is_subject=MAX(is_subject, ?), "
                "confidence=CASE WHEN MAX(is_subject, ?)=1 THEN 1.0 ELSE confidence END, "
                f"is_third_party=CASE WHEN {anchor} THEN 0 ELSE MAX(is_third_party, ?) END, "
                f"unverified=CASE WHEN {anchor} THEN 0 ELSE MIN(unverified, ?) END "
                "WHERE id=?",
                (prior, depth, ts, s, s, s, int(is_third_party), s, int(unverified), eid),
            )
            return eid, False
        eid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO entity (id, etype, value, confidence, prior, depth, is_subject, is_third_party, "
            "unverified, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (eid, etype, value, 1.0 if is_subject else prior, prior, depth, int(is_subject),
             int(is_third_party and not is_subject), int(unverified and not is_subject), ts, ts),
        )
        return eid, True

    def set_derived(self, eid: str, prior: float, depth: int, third_party: bool | None = None) -> None:
        """Resolver bookkeeping: prior and depth recomputed from current parents."""
        if third_party is None:
            self.conn.execute("UPDATE entity SET prior=?, depth=? WHERE id=?", (prior, depth, eid))
        else:
            self.conn.execute("UPDATE entity SET prior=?, depth=?, is_third_party=? WHERE id=?",
                              (prior, depth, int(third_party), eid))

    def set_score(self, eid: str, confidence: float, features: dict) -> None:
        self.conn.execute("UPDATE entity SET confidence=?, features=? WHERE id=?",
                          (confidence, json.dumps(features, sort_keys=True), eid))

    def set_pivot_status(self, eid: str, status: str) -> None:
        self.conn.execute("UPDATE entity SET pivot_status=? WHERE id=?", (status, eid))

    def entity(self, eid: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM entity WHERE id=?", (eid,)).fetchone()

    def entities(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM entity WHERE merged_into IS NULL ORDER BY etype, confidence DESC, value"
        ).fetchall()

    def resolve_ref(self, ref: str) -> sqlite3.Row:
        """Find an entity by id, unique id prefix (>= 6 chars) or 'Type:value'. Follows merges."""
        row = self.entity(ref)
        if row is None and ":" in ref:
            from .models import EntityType, canonicalize
            etype, _, value = ref.partition(":")
            try:
                value = canonicalize(EntityType(etype), value)
            except ValueError:
                pass  # unknown type or empty value: no match below
            row = self.conn.execute("SELECT * FROM entity WHERE etype=? AND value=?", (etype, value)).fetchone()
        if row is None and len(ref) >= 6:
            pattern = ref.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            rows = self.conn.execute("SELECT * FROM entity WHERE id LIKE ? ESCAPE '\\'", (pattern,)).fetchall()
            if len(rows) > 1:
                raise ValueError(f"entity reference {ref!r} is ambiguous ({len(rows)} matches)")
            row = rows[0] if rows else None
        if row is None:
            raise ValueError(f"no entity matches {ref!r}")
        seen = set()
        while row["merged_into"] and row["id"] not in seen:
            seen.add(row["id"])
            row = self.entity(row["merged_into"])
        return row

    def corroboration(self, eid: str) -> int:
        """Number of independent sources (distinct collectors) that produced this entity."""
        return self.conn.execute(
            "SELECT COUNT(DISTINCT collector) FROM observation WHERE output_entity=?", (eid,)
        ).fetchone()[0]

    # ---- associates (third parties related to the principal) -------------
    def ensure_associate(self, name: str, relationship: str, basis: str | None = None,
                         set_by: str = "auto") -> str:
        """Find or create the associate for a person. A specific relationship replaces 'unknown'
        or 'other'; an analyst's setting is never overwritten by a collector."""
        from .models import normalize_relationship
        from .resolve import name_tokens
        rel = normalize_relationship(relationship)
        key = " ".join(name_tokens(name)) or name.strip().lower()
        if not key:
            raise ValueError("associate name is empty")
        row = self.conn.execute("SELECT * FROM associate WHERE name_key=?", (key,)).fetchone()
        ts = now()
        if row is None:
            aid = str(uuid.uuid4())
            self.conn.execute("INSERT INTO associate VALUES (?,?,?,?,?,?,?,?)",
                              (aid, name.strip()[:200], key, rel, (basis or "")[:500], set_by, ts, ts))
            return aid
        vague = row["relationship"] in ("unknown", "other")
        if set_by == "analyst" or (row["set_by"] == "auto" and vague and rel not in ("unknown", "other")):
            self.conn.execute("UPDATE associate SET relationship=?, basis=?, set_by=?, updated_at=? WHERE id=?",
                              (rel, (basis or row["basis"] or "")[:500], set_by, ts, row["id"]))
        return row["id"]

    def assign_associate(self, eid: str, aid: str, descendants: bool = True) -> int:
        """Attach an entity (and the third-party selectors found through it) to an associate."""
        n = self.conn.execute("UPDATE entity SET associate_id=? WHERE id=? AND is_subject=0", (aid, eid)).rowcount
        if descendants:
            frontier, seen = [eid], {eid}
            while frontier:
                cur = frontier.pop()
                for child in self.neighbors(cur, "out"):
                    if child["id"] in seen or not child["is_third_party"] or child["is_subject"]:
                        continue
                    if child["associate_id"] and child["associate_id"] != aid:
                        continue  # already someone else's
                    seen.add(child["id"])
                    n += self.conn.execute("UPDATE entity SET associate_id=? WHERE id=?",
                                           (aid, child["id"])).rowcount
                    frontier.append(child["id"])
        self.conn.commit()
        return n

    def associates(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT a.*, COUNT(e.id) AS selectors FROM associate a "
            "LEFT JOIN entity e ON e.associate_id=a.id AND e.merged_into IS NULL "
            "GROUP BY a.id ORDER BY a.relationship, a.name").fetchall()

    def associate_entities(self, aid: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM entity WHERE associate_id=? AND merged_into IS NULL ORDER BY etype, value",
            (aid,)).fetchall()

    # ---- analyst labels -------------------------------------------------
    def set_label(self, eid: str, verdict: str, note: str | None = None, analyst: str | None = None) -> None:
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
        self.conn.execute(
            "INSERT INTO label VALUES (?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET "
            "verdict=excluded.verdict, note=excluded.note, analyst=excluded.analyst, "
            "updated_at=excluded.updated_at",
            (eid, verdict, note, analyst, now()),
        )
        if verdict == "confirmed":  # the analyst established it is the principal's
            self.conn.execute("UPDATE entity SET is_third_party=0, unverified=0 WHERE id=?", (eid,))
        elif verdict == "namesake":  # a different person: never expand from it
            self.conn.execute("UPDATE entity SET is_third_party=1 WHERE id=? AND is_subject=0", (eid,))
        self.conn.commit()

    def label(self, eid: str) -> str | None:
        row = self.conn.execute("SELECT verdict FROM label WHERE entity_id=?", (eid,)).fetchone()
        return row["verdict"] if row else None

    def labels(self) -> dict[str, str]:
        return {r["entity_id"]: r["verdict"] for r in self.conn.execute("SELECT entity_id, verdict FROM label")}

    def merge(self, src: str, dst: str) -> None:
        """Merge entity `src` into `dst` (the same real-world thing). Provenance moves to dst."""
        if src == dst:
            raise ValueError("cannot merge an entity into itself")
        a, b = self.entity(src), self.entity(dst)
        if a is None or b is None:
            raise ValueError("unknown entity")
        if a["merged_into"] or b["merged_into"]:
            raise ValueError("entity has already been merged; use the surviving entity")
        c = self.conn
        try:
            c.execute("UPDATE observation SET output_entity=? WHERE output_entity=?", (dst, src))
            c.execute("UPDATE observation SET input_entity=? WHERE input_entity=?", (dst, src))
            for col in ("src", "dst"):
                for l in c.execute(f"SELECT * FROM link WHERE {col}=?", (src,)).fetchall():
                    s2, d2 = (dst, l["dst"]) if col == "src" else (l["src"], dst)
                    c.execute("DELETE FROM link WHERE id=?", (l["id"],))
                    if s2 != d2:
                        c.execute("INSERT OR IGNORE INTO link (id, src, dst, rel, confidence, hit_confidence, "
                                  "observation_id) VALUES (?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), s2, d2, l["rel"], l["confidence"], l["hit_confidence"],
                                   l["observation_id"]))
            c.execute("DELETE FROM task WHERE entity_id=? AND status='queued'", (src,))
            c.execute(
                "UPDATE entity SET prior=MAX(prior, ?), depth=MIN(depth, ?), is_subject=MAX(is_subject, ?), "
                "unverified=MIN(unverified, ?), associate_id=COALESCE(associate_id, ?), "
                "is_third_party=CASE WHEN MAX(is_subject, ?)=1 THEN 0 ELSE MAX(is_third_party, ?) END WHERE id=?",
                (a["prior"], a["depth"], a["is_subject"], a["unverified"], a["associate_id"], a["is_subject"],
                 a["is_third_party"], dst))
            c.execute("UPDATE entity SET merged_into=?, pivot_status='merged' WHERE id=?", (dst, src))
            if not self.label(dst):
                c.execute("UPDATE label SET entity_id=? WHERE entity_id=?", (dst, src))
            c.commit()
        except BaseException:
            c.rollback()
            raise

    # ---- graph queries for the resolver ---------------------------------
    def neighbors(self, eid: str, direction: str = "out") -> list[sqlite3.Row]:
        """Linked entities plus the link's rel. 'out' = things found on/from this entity."""
        join, where = ("l.dst", "l.src") if direction == "out" else ("l.src", "l.dst")
        return self.conn.execute(
            f"SELECT e.*, l.rel FROM link l JOIN entity e ON e.id={join} "
            f"WHERE {where}=? AND e.merged_into IS NULL", (eid,)).fetchall()

    def observations(self, eid: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM observation WHERE output_entity=? ORDER BY retrieved_at", (eid,)).fetchall()

    def anchors(self) -> list[sqlite3.Row]:
        """Entities known to be the principal's: seeds and analyst-confirmed."""
        return self.conn.execute(
            "SELECT e.* FROM entity e LEFT JOIN label l ON l.entity_id=e.id "
            "WHERE e.merged_into IS NULL AND (e.is_subject=1 OR l.verdict='confirmed')").fetchall()

    # ---- provenance ---------------------------------------------------
    def add_observation(self, collector: str, input_entity: str, output_entity: str,
                        source_url: str | None, evidence_sha: str | None, raw: dict) -> str:
        oid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO observation VALUES (?,?,?,?,?,?,?,?)",
            (oid, collector, input_entity, output_entity, source_url, now(), evidence_sha,
             json.dumps(raw, default=str) if raw else None),
        )
        return oid

    def add_link(self, src: str, dst: str, rel: str, confidence: float, observation_id: str,
                 hit_confidence: float = 1.0) -> None:
        self.conn.execute(
            "INSERT INTO link (id, src, dst, rel, confidence, hit_confidence, observation_id) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(src,dst,rel) DO UPDATE SET "
            "confidence=MAX(confidence, excluded.confidence), "
            "hit_confidence=MAX(hit_confidence, excluded.hit_confidence)",
            (str(uuid.uuid4()), src, dst, rel, confidence, hit_confidence, observation_id),
        )

    def in_links(self, eid: str) -> list[sqlite3.Row]:
        """Parents with their current score/flags and the hit confidence of each link."""
        return self.conn.execute(
            "SELECT p.id, p.confidence, p.depth, p.is_third_party, p.is_subject, l.hit_confidence, "
            "(SELECT verdict FROM label WHERE entity_id=p.id) AS verdict "
            "FROM link l JOIN entity p ON p.id=l.src WHERE l.dst=? AND p.merged_into IS NULL", (eid,)).fetchall()

    def chain(self, eid: str, max_hops: int = 10) -> list[tuple[sqlite3.Row, str | None]]:
        """Walk back from an entity to a seed along the strongest incoming link."""
        out, seen, cur = [], set(), eid
        for _ in range(max_hops):
            if cur in seen:
                break
            seen.add(cur)
            ent = self.entity(cur)
            link = self.conn.execute(
                "SELECT l.src, l.rel, o.collector FROM link l LEFT JOIN observation o ON o.id=l.observation_id "
                "WHERE l.dst=? ORDER BY l.confidence DESC LIMIT 1", (cur,)
            ).fetchone()
            out.append((ent, f"{link['rel']} via {link['collector']}" if link else None))
            if not link:
                break
            cur = link["src"]
        return list(reversed(out))

    def evidence_for_url(self, url: str, collector: str) -> str | None:
        """Most recent evidence hash a collector stored for a URL (lets later passes reuse a fetch)."""
        row = self.conn.execute(
            "SELECT evidence_sha256 FROM observation WHERE collector=? AND source_url=? "
            "AND evidence_sha256 IS NOT NULL ORDER BY retrieved_at DESC LIMIT 1", (collector, url)).fetchone()
        return row["evidence_sha256"] if row else None

    # ---- LLM assessments -------------------------------------------------
    def add_assessment(self, entity_id: str | None, role: str, model: str, prompt_version: str,
                       output: dict, cost: float) -> str:
        aid = str(uuid.uuid4())
        self.conn.execute("INSERT INTO assessment VALUES (?,?,?,?,?,?,?,?)",
                          (aid, entity_id, role, model, prompt_version, json.dumps(output), cost, now()))
        self.conn.commit()
        return aid

    def latest_assessment(self, entity_id: str, role: str) -> dict | None:
        row = self.conn.execute(
            "SELECT output_json FROM assessment WHERE entity_id=? AND role=? "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1", (entity_id, role)).fetchone()
        return json.loads(row["output_json"]) if row else None

    # ---- task queue ---------------------------------------------------
    def enqueue(self, entity_id: str, collector: str, depth: int, priority: float = 0.0) -> bool:
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO task (id, entity_id, collector, depth, status, priority, created_at) "
            "VALUES (?,?,?,?, 'queued', ?, ?)",
            (str(uuid.uuid4()), entity_id, collector, depth, priority, now()),
        )
        if cur.rowcount == 1:
            return True
        # Already known. Callers only enqueue eligible work, so a task previously skipped by
        # policy (entity was low-confidence, unconfirmed, ...) is revived; a queued one is re-ranked.
        revived = self.conn.execute(
            "UPDATE task SET status='queued', error=NULL, note=NULL, priority=? + boost, depth=? "
            "WHERE entity_id=? AND collector=? AND status='skipped_policy'",
            (priority, depth, entity_id, collector)).rowcount
        self.conn.execute("UPDATE task SET priority=? + boost, depth=? WHERE entity_id=? AND collector=? "
                          "AND status='queued'", (priority, depth, entity_id, collector))
        return revived == 1

    def boost_task(self, entity_id: str, collector: str, boost: float) -> bool:
        cur = self.conn.execute(
            "UPDATE task SET priority=priority - boost + ?, boost=? WHERE entity_id=? AND collector=? "
            "AND status='queued'", (boost, boost, entity_id, collector))
        return cur.rowcount == 1

    def claim_task(self, collectors: set[str]) -> sqlite3.Row | None:
        """Claim the highest-priority queued task for one of the loaded collectors."""
        if not collectors:
            return None
        marks = ",".join("?" * len(collectors))
        row = self.conn.execute(
            f"SELECT * FROM task WHERE status='queued' AND collector IN ({marks}) "
            "ORDER BY priority DESC, depth, created_at LIMIT 1", tuple(collectors)
        ).fetchone()
        if row:
            self.conn.execute("UPDATE task SET status='running' WHERE id=?", (row["id"],))
            self.conn.commit()
        return row

    def queued(self, limit: int = 50) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT t.*, e.etype, e.value, e.confidence FROM task t JOIN entity e ON e.id=t.entity_id "
            "WHERE t.status='queued' ORDER BY t.priority DESC LIMIT ?", (limit,)).fetchall()

    def finish_task(self, tid: str, status: str, cost: float = 0.0, error: str | None = None,
                    hits: int | None = None, note: dict | None = None) -> None:
        # Cost accumulates: a monitored task that re-runs is charged each time it runs.
        self.conn.execute(
            "UPDATE task SET status=?, cost_usd=cost_usd + ?, error=?, hits=?, note=?, finished_at=? WHERE id=?",
            (status, cost, error, hits, json.dumps(note) if note else None, now(), tid),
        )
        self.conn.commit()

    def requeue(self, statuses: tuple[str, ...] = ("running",)) -> int:
        """Put tasks back in the queue: interrupted ('running') and, on request, retryable ones."""
        marks = ",".join("?" * len(statuses))
        cur = self.conn.execute(
            f"UPDATE task SET status='queued', error=NULL, note=NULL WHERE status IN ({marks})", statuses
        )
        self.conn.commit()
        return cur.rowcount

    def requeue_stale(self, older_than_iso: str) -> int:
        """Monitoring: re-run finished tasks whose results are older than a cutoff."""
        cur = self.conn.execute(
            "UPDATE task SET status='queued', error=NULL, note=NULL WHERE status IN ('done','partial') "
            "AND finished_at < ?", (older_than_iso,))
        self.conn.commit()
        return cur.rowcount

    def spend(self) -> float:
        return self.conn.execute(
            "SELECT (SELECT COALESCE(SUM(cost_usd),0) FROM task) + "
            "(SELECT COALESCE(SUM(cost_usd),0) FROM assessment)").fetchone()[0]

    def task_counts(self) -> dict[str, int]:
        return {r[0]: r[1] for r in self.conn.execute("SELECT status, COUNT(*) FROM task GROUP BY status")}

    # ---- run log --------------------------------------------------------
    def start_run(self, config: dict, loaded: list[str], skipped: dict[str, str]) -> str:
        rid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO run (id, started_at, config, collectors_loaded, collectors_skipped) VALUES (?,?,?,?,?)",
            (rid, now(), json.dumps(config), json.dumps(loaded), json.dumps(skipped)),
        )
        self.conn.commit()
        return rid

    def finish_run(self, rid: str, result: dict) -> None:
        self.conn.execute("UPDATE run SET finished_at=?, result=? WHERE id=?", (now(), json.dumps(result), rid))
        self.conn.commit()

    def last_run(self) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM run ORDER BY started_at DESC, rowid DESC LIMIT 1").fetchone()

    def runs(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM run ORDER BY started_at, rowid").fetchall()
