"""The chaining engine: run collectors, resolve hits into entities, schedule pivots.

Loop (one `run`):
  1. rescore every entity (resolver) and reconcile the queue with the loaded collectors
  2. drain the queue best-first (priority = expected value of the lead / cost)
  3. when the queue is empty: LLM passes, if configured -- adjudicate uncertain
     entities, challenge confident ones (skeptic), ask the planner for new leads
  4. rescore, reconcile, repeat 2-3 up to `rounds` times or until nothing new is queued

Pivot rules. An entity is never expanded if it is:
  * deeper than max_depth hops from a seed,
  * a third party (consent covers the principal, not everyone the graph touches),
  * labelled rejected or namesake by an analyst.
Otherwise a collector runs on it if it is a seed or analyst-confirmed, or:
  * confidence >= the collector's floor (`min_confidence`, default `threshold`), and
  * weak selector types need >= `corroboration` distinct collectors, unless the
    resolver's confidence is >= `strong_threshold` (e.g. a profile that links back
    to the principal's own email) or the collector opts out (`requires_corroboration`).
Spend stays under `budget_usd`; paid work reserves its cost before it starts.

Every entity records why it was or was not pivoted (`entity.pivot_status`), and
every run re-evaluates all entities against the collectors loaded *now*.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .collectors import Collector
from .collectors.base import CollectorContext, safe_text
from .config import load_weights
from .db import Store
from .evidence import EvidenceStore
from .models import STRONG, EntityType, Hit, Result, canonicalize
from .resolve import Resolver

log = logging.getLogger("shepard_osint")


@dataclass
class EngineConfig:
    max_depth: int = 3
    threshold: float = 0.7
    strong_threshold: float = 0.9
    corroboration: int = 2
    budget_usd: float = 5.0
    workers: int = 4
    max_tasks: int = 1000           # per run
    retry_failed: bool = False      # requeue error/partial/skipped_budget tasks at start
    consent_recheck_s: float = 30.0
    rounds: int = 3                 # queue drains separated by LLM passes (1 = no LLM passes)
    assess_max: int = 25            # entities per LLM resolver/skeptic pass
    assess_band: tuple[float, float] = (0.3, 0.85)  # resolver adjudicates entities in this band
    agent_floor: float = 0.3        # agent mode: minimum confidence an agent may investigate from

    def __post_init__(self):
        if self.workers < 1 or self.rounds < 1:
            raise ValueError("workers and rounds must be >= 1")
        if self.max_depth < 0 or self.max_tasks < 1 or self.budget_usd < 0 or self.assess_max < 0:
            raise ValueError("max_depth >= 0, max_tasks >= 1, budget >= 0 and assess_max >= 0 are required")
        if not (0 <= self.threshold <= 1 and 0 <= self.strong_threshold <= 1):
            raise ValueError("thresholds must be between 0 and 1")


class EngagementLocked(RuntimeError):
    pass


class Engine:
    def __init__(self, store: Store, evidence: EvidenceStore, collectors: list[Collector],
                 cfg: EngineConfig, skipped: dict[str, str] | None = None,
                 weights: dict[str, float] | None = None, llm=None):
        self.store, self.evidence, self.cfg, self.llm = store, evidence, cfg, llm
        self.collectors = {c.name: c for c in collectors}
        self.skipped = dict(skipped or {})
        self.resolver = Resolver(store, weights if weights is not None else load_weights())
        eng = store.engagement()
        ctx = CollectorContext(store, evidence, eng["principal_name"] if eng else "", llm)
        for c in collectors:
            c.bind(ctx)
        self.tasks_run = 0
        self.llm_stats: list[dict] = []
        # Agent mode (MCP server): an agent chooses each step, so confidence floors and the
        # corroboration rule become judgement calls above `agent_floor`. Consent, third-party,
        # analyst labels, depth, unverified content and budget remain hard rules.
        self.agent_mode = False
        self.content_sources = {"agent"}  # findings an agent records from pages it read
        self._reserved = 0.0
        self._consent_checked = 0.0
        self._abort: BaseException | None = None

    # ---- seeding ------------------------------------------------------
    def seed(self, etype: EntityType, value: str) -> str:
        self.store.verify_consent()
        eid, _ = self.store.upsert_entity(etype.value, canonicalize(etype, value), 1.0, 0, is_subject=True)
        self.resolver.score(eid)
        self.schedule(eid)
        self.store.conn.commit()
        return eid

    # ---- pivot policy -------------------------------------------------
    def gate(self, ent) -> tuple[bool, str]:
        """Entity-level rules that no collector or confidence can override."""
        verdict = self.store.label(ent["id"])
        if verdict in ("rejected", "namesake"):
            return False, f"analyst_{verdict}"
        if ent["depth"] > self.cfg.max_depth:
            return False, "max_depth"
        if ent["is_third_party"]:
            return False, "third_party"
        return True, "ok"

    def eligible(self, ent, collector: Collector) -> tuple[bool, str]:
        ok, why = self.gate(ent)
        if not ok:
            return ok, why
        if ent["is_subject"] or self.store.label(ent["id"]) == "confirmed":
            return True, "anchor"
        # Something only ever seen in scraped content (a page, a search result, an LLM read)
        # may be planted or about someone else. Passive fetchers may look at it; paid and
        # active sources (brokers, registration probes, searches) need a second, non-content
        # source or an analyst confirmation first.
        if ent["unverified"] and not collector.acts_on_unverified:
            return False, "unverified_content_only"
        if self.agent_mode:
            floor = collector.floor(EntityType(ent["etype"]))
            floor = self.cfg.agent_floor if floor is None else min(floor, self.cfg.agent_floor)
            return (True, "ok") if ent["confidence"] >= floor else (False, "low_confidence")
        floor = collector.floor(EntityType(ent["etype"]))
        floor = self.cfg.threshold if floor is None else floor
        if ent["confidence"] < floor:
            return False, "low_confidence"
        if (collector.requires_corroboration and EntityType(ent["etype"]) not in STRONG
                and ent["confidence"] < self.cfg.strong_threshold
                and self.store.corroboration(ent["id"]) < self.cfg.corroboration):
            return False, "uncorroborated_weak_selector"
        return True, "ok"

    # Kept for callers/tests that ask the entity-level question.
    def should_pivot(self, ent) -> tuple[bool, str]:
        results = [self.eligible(ent, c) for c in self._consumers(ent)] or [self.gate(ent)]
        for ok, why in results:
            if ok:
                return True, why
        return results[0]

    def _consumers(self, ent) -> list[Collector]:
        etype = EntityType(ent["etype"])
        return [c for c in self.collectors.values() if etype in c.consumes and c.accepts(etype, ent["value"])]

    def priority(self, ent, collector: Collector) -> float:
        """Best-first: likely-the-principal's leads on high-yield, cheap sources go first."""
        return round(ent["confidence"] * collector.value - 0.05 * ent["depth"]
                     - min(collector.cost_usd * 5, 1.0), 4)

    def schedule(self, eid: str) -> int:
        ent = self.store.entity(eid)
        ok, reason = self.gate(ent)
        if not ok:
            self.store.set_pivot_status(eid, reason)
            return 0
        consumers = self._consumers(ent)
        if not consumers:
            self.store.set_pivot_status(eid, "no_collector")
            return 0
        n, reasons = 0, []
        for c in consumers:
            ok, why = self.eligible(ent, c)
            if ok:
                n += self.store.enqueue(eid, c.name, ent["depth"], self.priority(ent, c))
            else:
                reasons.append(why)
        self.store.set_pivot_status(eid, "scheduled" if len(reasons) < len(consumers) else reasons[0])
        return n

    def reconcile(self) -> int:
        """Re-evaluate every entity against current config, scores and loaded collectors."""
        n = sum(self.schedule(e["id"]) for e in self.store.entities())
        self.store.conn.commit()
        return n

    # ---- resolution ---------------------------------------------------
    def ingest(self, collector: str, parent, hit: Hit, dropped: list[str]) -> str | None:
        try:
            value = canonicalize(hit.etype, hit.value)
        except ValueError as e:
            dropped.append(f"{hit.etype.value} {hit.value[:60]!r}: {e}")
            return None
        # The sighting's prior decays along the chain: a hit is only as good as its parent.
        prior = round(parent["confidence"] * hit.confidence, 4)
        third = hit.third_party or bool(parent["is_third_party"])
        c = self.collectors.get(collector)
        unverified = bool(c and c.unverified_output) or collector in self.content_sources or bool(parent["unverified"])
        eid, _ = self.store.upsert_entity(hit.etype.value, value, prior, parent["depth"] + 1,
                                          is_third_party=third, unverified=unverified)
        self._record_associate(collector, parent, hit, eid)
        sha = self.evidence.put(hit.evidence) if hit.evidence else None
        oid = self.store.add_observation(collector, parent["id"], eid, hit.source_url, sha, hit.raw)
        self.store.add_link(parent["id"], eid, hit.rel, prior, oid, hit.confidence)
        self.resolver.score(eid)
        if hit.children:
            me = self.store.entity(eid)
            for child in hit.children:
                self.ingest(collector, me, child, dropped)
            self.resolver.score(eid)  # what was found on it (name, links, avatar) is evidence about it
        # Re-evaluate on every sighting: corroboration and evidence can promote an entity.
        self.schedule(eid)
        return eid

    def _record_associate(self, collector: str, parent, hit: Hit, eid: str) -> None:
        """Log whose selector a third-party hit is and how they relate to the principal. This is
        bookkeeping only: third parties are still never expanded."""
        ent = self.store.entity(eid)
        if ent["is_subject"] or not ent["is_third_party"]:
            return
        name = hit.belongs_to or (hit.value if hit.etype == EntityType.PERSON and hit.relationship else None)
        if name:
            basis = f"{collector}: {hit.rel}" + (f" - {hit.raw['quote'][:200]!r}" if hit.raw.get("quote") else "")
            aid = self.store.ensure_associate(name, hit.relationship or "unknown", basis)
            if not ent["associate_id"]:
                self.store.conn.execute("UPDATE entity SET associate_id=? WHERE id=?", (aid, eid))
        elif parent["associate_id"] and not ent["associate_id"]:
            # Found on an associate's account/page: it is theirs too.
            self.store.conn.execute("UPDATE entity SET associate_id=? WHERE id=?", (parent["associate_id"], eid))

    # ---- run loop -----------------------------------------------------
    def _check_consent(self) -> None:
        if time.monotonic() - self._consent_checked >= self.cfg.consent_recheck_s:
            self.store.verify_consent()
            self._consent_checked = time.monotonic()

    def can_spend(self, cost: float) -> bool:
        if cost <= 0:
            return True  # free work is never blocked by budget
        return self.store.spend() + self._reserved + cost <= self.cfg.budget_usd + 1e-9

    async def _run_task(self, task) -> None:
        collector = self.collectors[task["collector"]]
        cost = collector.cost_usd
        # Policy is re-checked at execution time: the entity may since have been flagged
        # third-party, rescored lower, labelled by an analyst, or the run may be stricter.
        ok, reason = self.eligible(self.store.entity(task["entity_id"]), collector)
        if not ok:
            self.store.finish_task(task["id"], "skipped_policy", note={"reason": reason})
            return
        # Reserve before awaiting so concurrent workers cannot jointly overspend.
        if not self.can_spend(cost):
            self.store.finish_task(task["id"], "skipped_budget", note={"cost_usd": cost})
            return
        self._reserved += cost
        try:
            parent = self.store.entity(task["entity_id"])
            try:
                out = await collector.run(EntityType(parent["etype"]), parent["value"])
            except Exception as e:  # one failing source must not stop the engagement
                log.warning("%s on %s failed: %s", collector.name, safe_text(parent["value"], 100),
                            safe_text(str(e)), exc_info=log.isEnabledFor(logging.DEBUG))
                spent = getattr(e, "cost_usd", None)  # e.g. a truncated LLM call that was still billed
                self.store.finish_task(task["id"], "error", cost if spent is None else spent,
                                       f"{type(e).__name__}: {e}"[:1000])
                return
            result = out if isinstance(out, Result) else Result(list(out))
            actual = float(result.stats.get("cost_usd", cost)) if isinstance(result.stats, dict) else cost
            dropped: list[str] = []
            try:
                # No awaits from here to finish_task: this task's writes commit atomically.
                for hit in result.hits:
                    self.ingest(collector.name, parent, hit, dropped)
                captures = [self.evidence.put(b) for b in result.captures]
            except Exception as e:
                self.store.conn.rollback()
                log.error("ingest of %s results for %s failed: %s", collector.name, parent["value"], e)
                self.store.finish_task(task["id"], "error", actual, f"ingest failed: {type(e).__name__}: {e}"[:1000])
                return
            warnings = list(result.warnings)
            if dropped:
                warnings.append(f"{len(dropped)} malformed hits dropped (e.g. {dropped[0]})")
            note = {"stats": result.stats, "warnings": warnings} if (result.stats or warnings) else None
            if captures:
                note = {**(note or {}), "captures": captures}
            status = "partial" if warnings else "done"
            self.store.finish_task(task["id"], status, actual, hits=len(result.hits), note=note)
            log.info("%-10s %s -> %d hits%s", collector.name, parent["value"], len(result.hits),
                     f" (partial: {'; '.join(warnings)})" if warnings else "")
        finally:
            self._reserved -= cost

    async def _worker(self, state: dict) -> None:
        while self.tasks_run < self.cfg.max_tasks and self._abort is None:
            try:
                self._check_consent()
            except Exception as e:  # incl. OSError on a locked/unreadable consent file
                self._abort = e
                return
            task = self.store.claim_task(set(self.collectors))
            if task is None:
                if state["inflight"] == 0:  # nothing queued and nobody can produce more
                    return
                await asyncio.sleep(0.1)
                continue
            state["inflight"] += 1
            self.tasks_run += 1
            try:
                await self._run_task(task)
            except BaseException as e:  # never leave a task 'running', even on Ctrl-C
                self.store.conn.rollback()
                try:
                    status = "error" if isinstance(e, Exception) else "queued"
                    self.store.finish_task(task["id"], status, error=f"internal: {type(e).__name__}: {e}"[:1000])
                except Exception:
                    log.exception("could not record failure of task %s", task["id"])
                if not isinstance(e, Exception):
                    raise
            finally:
                state["inflight"] -= 1

    async def _drain(self) -> None:
        state = {"inflight": 0}
        await asyncio.gather(*(self._worker(state) for _ in range(self.cfg.workers)))

    def _has_runnable(self) -> bool:
        if not self.collectors:
            return False
        marks = ",".join("?" * len(self.collectors))
        return self.store.conn.execute(
            f"SELECT 1 FROM task WHERE status='queued' AND collector IN ({marks}) LIMIT 1",
            tuple(self.collectors)).fetchone() is not None

    async def _llm_passes(self, plan: bool) -> dict:
        """Resolver, skeptic (and planner) passes between queue drains. No-op without an LLM."""
        if self.llm is None:
            return {}
        from . import assess  # local import: keeps the core free of LLM code paths
        self.store.verify_consent()
        return await assess.run_passes(self, plan=plan)

    async def face_pass(self) -> dict:
        """Cross-reference collected photos against the principal's reference faces, then rescore.
        Database work stays on this thread; only the face worker runs in a thread. Does nothing
        (and says why) without biometric consent, the models or OpenCV."""
        from . import faces
        ok, why = faces.available(self.store)
        if not ok:
            return {"skipped": why}
        try:
            plan = faces.plan_pass(self.store, self.evidence)
            if "request" not in plan:
                if plan.get("cleared"):
                    self.resolver.rescore_all()
                return plan
            out = await asyncio.to_thread(faces._run_worker, plan["request"])
            stats = faces.record_pass(self.store, plan, out)
        except Exception as e:  # an enrichment: never abort a run over it
            log.warning("face matching failed: %s", e)
            return {"error": str(e)}
        if stats.get("compared") or stats.get("cleared"):
            self.resolver.rescore_all()
            self.reconcile()
        return stats

    def limitations(self) -> dict[str, str]:
        out = {}
        for c in self.collectors.values():
            for msg in c.limitations():
                out[c.name] = msg
        return out

    async def run_one(self, eid: str, collector_name: str, rerun: bool = False) -> dict:
        """Agent mode: run one collector on one entity now, under the same policy, budget,
        provenance and evidence handling as the queue. Returns what it produced."""
        self.store.verify_consent()
        c = self.collectors.get(collector_name)
        if c is None:
            why = self.skipped.get(collector_name, "unknown collector")
            return {"refused": "collector_unavailable", "detail": why}
        ent = self.store.entity(eid)
        etype = EntityType(ent["etype"])
        if etype not in c.consumes or not c.accepts(etype, ent["value"]):
            return {"refused": "wrong_input", "detail": f"{c.name} takes {sorted(t.value for t in c.consumes)}"}
        ok, why = self.eligible(ent, c)
        if not ok:
            return {"refused": why}
        task = self.store.conn.execute("SELECT * FROM task WHERE entity_id=? AND collector=?",
                                       (eid, c.name)).fetchone()
        if task and task["status"] in ("done", "partial") and not rerun:
            return {"already_run": True, "status": task["status"], "finished_at": task["finished_at"],
                    "produced": self.produced(eid, c.name)}
        if task and task["status"] == "running":
            return {"refused": "already_running"}
        self.store.enqueue(eid, c.name, ent["depth"], 10.0)
        if task:
            self.store.conn.execute("UPDATE task SET status='queued' WHERE id=?", (task["id"],))
        self.store.conn.execute("UPDATE task SET status='running' WHERE entity_id=? AND collector=?", (eid, c.name))
        self.store.conn.commit()
        task = self.store.conn.execute("SELECT * FROM task WHERE entity_id=? AND collector=?",
                                       (eid, c.name)).fetchone()
        self.tasks_run += 1
        try:
            await self._run_task(task)
        except BaseException as e:
            self.store.conn.rollback()
            self.store.finish_task(task["id"], "error" if isinstance(e, Exception) else "queued",
                                   error=f"internal: {type(e).__name__}: {e}"[:1000])
            raise
        done = self.store.conn.execute("SELECT * FROM task WHERE id=?", (task["id"],)).fetchone()
        note = json.loads(done["note"]) if done["note"] else {}
        return {"status": done["status"], "error": done["error"], "warnings": note.get("warnings", []),
                "stats": note.get("stats", {}), "cost_usd": done["cost_usd"],
                "produced": self.produced(eid, c.name)}

    def produced(self, eid: str, collector: str, limit: int = 60) -> list[dict]:
        rows = self.store.conn.execute(
            "SELECT DISTINCT e.* FROM observation o JOIN entity e ON e.id=o.output_entity "
            "WHERE o.input_entity=? AND o.collector=? AND e.merged_into IS NULL "
            "ORDER BY e.confidence DESC LIMIT ?", (eid, collector, limit)).fetchall()
        return [entity_brief(r) for r in rows]

    async def run(self, lock: bool = True) -> dict[str, int]:
        self.store.verify_consent()
        self._consent_checked = time.monotonic()
        with (_lock(self.store.path) if lock else contextlib.nullcontext()):
            self.store.requeue(("running", "error", "partial", "skipped_budget")
                               if self.cfg.retry_failed else ("running",))
            self.resolver.rescore_all()
            self.reconcile()
            run_id = self.store.start_run(_jsonable(asdict(self.cfg)), sorted(self.collectors), self.skipped)
            rounds_done = 0
            self.llm_stats = []
            try:
                for rnd in range(self.cfg.rounds):
                    await self._drain()
                    rounds_done = rnd + 1
                    if self._abort:
                        break
                    last = rnd == self.cfg.rounds - 1 or self.tasks_run >= self.cfg.max_tasks
                    stats = await self._llm_passes(plan=not last)
                    if stats:
                        self.llm_stats.append(stats)
                    self.face_stats = await self.face_pass()
                    self.resolver.rescore_all()
                    self.reconcile()
                    if last or not self._has_runnable():
                        break
            except Exception as e:
                self._abort = e
            finally:
                counts = self.store.task_counts()
                self.store.finish_run(run_id, {
                    "tasks": counts, "aborted": str(self._abort) if self._abort else None,
                    "max_tasks_hit": self.tasks_run >= self.cfg.max_tasks and bool(counts.get("queued")),
                    "rounds": rounds_done, "llm": self.llm_stats, "llm_on": self.llm is not None,
                    "faces": getattr(self, "face_stats", None),
                    "limitations": self.limitations(),
                })
        if self._abort:
            raise RuntimeError(f"run stopped: {self._abort}")
        return counts

    def llm_incomplete(self) -> dict:
        """LLM work that failed or was skipped for budget in the last run (coverage, exit code)."""
        tot = {"failed": 0, "skipped_budget": 0, "unassessed": 0}
        for st in getattr(self, "llm_stats", []):
            for k in tot:
                tot[k] += int(st.get(k, 0))
        return {k: v for k, v in tot.items() if v}


def entity_brief(e) -> dict:
    """Compact entity view for agents and tool results."""
    from .resolve import explain
    return {"id": e["id"][:8], "type": e["etype"], "value": e["value"][:300],
            "confidence": round(e["confidence"], 3), "hop": e["depth"],
            **({"seed": True} if e["is_subject"] else {}),
            **({"third_party": True} if e["is_third_party"] else {}),
            **({"unverified": True} if e["unverified"] else {}),
            "why": explain(e["features"])}


def _jsonable(d: dict) -> dict:
    return {k: list(v) if isinstance(v, tuple) else v for k, v in d.items()}


class _lock:
    """Single-writer lock beside the DB so two processes never drive one engagement."""

    def __init__(self, db_path: Path):
        self.path = Path(str(db_path) + ".lock")

    def __enter__(self):
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise EngagementLocked(
                f"{self.path} exists: another run is active, or a previous run crashed. "
                "If no session is running, `shepard unlock <engagement>` removes a stale lock safely."
            ) from None
        from .paths import lock_text
        with os.fdopen(fd, "w") as f:
            f.write(lock_text())  # pid + host, so `shepard unlock` can tell a crashed run from a live one
        return self

    def __exit__(self, *exc):
        self.path.unlink(missing_ok=True)


def evidence_dir_for(db_path: Path) -> Path:
    return db_path.with_name(db_path.stem + "_evidence")
