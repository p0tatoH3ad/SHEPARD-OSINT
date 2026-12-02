"""LLM passes between queue drains: resolver, skeptic, planner.

* resolver: for uncertain entities, weigh evidence for and against "this is the
  principal's" and return a bucketed verdict. It becomes one resolver feature
  (`llm_adjudication`) with a learnable weight, so it informs the score without
  replacing it, and `tune` learns how much to trust it.
* skeptic: for confident, high-impact findings, actively look for the namesake or
  innocent explanation. A "doubtful" verdict lowers the score and flags the
  finding as contested in the report.
* planner: proposes new web-search queries and re-prioritises queued tasks. It
  cannot override pivot rules: every query must contain a seed or confirmed
  selector verbatim, and boosts only reorder tasks that are already eligible.

Each call is recorded in `assessment` with model, prompt version and cost, and
is skipped if the entity's evidence has not changed since the last assessment.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re

from .llm import PROMPT_VERSION, UNTRUSTED_NOTE, LLMError, fence
from .models import EntityType, canonicalize

log = logging.getLogger("osint_harness")
EST_COST = {"resolver": 0.06, "skeptic": 0.08, "planner": 0.10}
ASSESSABLE = {EntityType.ACCOUNT.value, EntityType.PERSON.value, EntityType.ADDRESS.value,
              EntityType.EMAIL.value, EntityType.PHONE.value, EntityType.USERNAME.value}

RESOLVER_SCHEMA = {
    "type": "object",
    "properties": {
        "evidence_for": {"type": "array", "items": {"type": "string"}},
        "evidence_against": {"type": "array", "items": {"type": "string"}},
        "verdict": {"type": "string", "enum": ["strong_against", "against", "neutral", "for", "strong_for"]},
        "reason": {"type": "string"},
    },
    "required": ["evidence_for", "evidence_against", "verdict", "reason"],
    "additionalProperties": False,
}
SKEPTIC_SCHEMA = {
    "type": "object",
    "properties": {
        "alternative_explanations": {"type": "array", "items": {"type": "string"}},
        "verdict": {"type": "string", "enum": ["holds", "doubtful"]},
        "what_would_confirm": {"type": "string"},
    },
    "required": ["alternative_explanations", "verdict", "what_would_confirm"],
    "additionalProperties": False,
}
PLANNER_SCHEMA = {
    "type": "object",
    "properties": {
        "queries": {"type": "array", "items": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "rationale": {"type": "string"}},
            "required": ["query", "rationale"], "additionalProperties": False}},
        "boosts": {"type": "array", "items": {
            "type": "object",
            "properties": {"task": {"type": "string"}, "boost": {"type": "number"}, "rationale": {"type": "string"}},
            "required": ["task", "boost", "rationale"], "additionalProperties": False}},
    },
    "required": ["queries", "boosts"],
    "additionalProperties": False,
}

RESOLVER_SYSTEM = f"""You assess whether a single online identifier belongs to a specific person (the
principal) in a consented exposure assessment. {UNTRUSTED_NOTE}
Weigh concrete evidence only: shared selectors, profile fields, links between profiles, location,
consistency of timeline, how common the name or handle is. A shared common name or handle alone is
weak. List evidence for and against, then give a verdict:
strong_for / for / neutral / against / strong_against. Prefer neutral when evidence is thin."""

SKEPTIC_SYSTEM = f"""You are the skeptic on an OSINT review. A finding has been attributed to the principal
with high confidence. {UNTRUSTED_NOTE}
Try to break the attribution: could this be a namesake, a shared or recycled handle, a family member,
a colleague, a parody, scraped or aggregated data about someone else, or a stale record? List plausible
alternative explanations grounded in the evidence. Verdict "doubtful" only if an alternative is at least
reasonably likely given the evidence; otherwise "holds". Say what would confirm it either way."""

PLANNER_SYSTEM = f"""You plan the next steps of a consented OSINT exposure assessment of one principal.
{UNTRUSTED_NOTE}
You may (1) propose up to 8 web-search queries and (2) re-prioritise queued tasks.
Rules: every query MUST contain, verbatim, at least one of the known selectors listed under
"Known selectors" (queries without one are discarded). Target the principal's own exposure
(profiles, broker listings, mentions, documents), never relatives or colleagues. Do not repeat
queries already run. Boosts are between -1 and 1 and refer to a queued task by its id."""


def fingerprint(ent) -> str:
    """Identity of the *evidence* an assessment saw. LLM-derived features are excluded (an
    assessment must not invalidate itself), and the prompt version is included."""
    x = {k: v for k, v in json.loads(ent["features"] or "{}").get("x", {}).items()
         if not k.startswith(("llm_", "skeptic_"))}
    return hashlib.sha256(json.dumps([PROMPT_VERSION, ent["value"], x], sort_keys=True).encode()).hexdigest()[:16]


def dossier(store, ent, max_items: int = 30) -> str:
    lines = [f"Candidate: {ent['etype']} {ent['value']}",
             f"Current score: {ent['confidence']:.2f} (hop {ent['depth']} from a seed)"]
    chain = " -> ".join(f"{c['etype']} {c['value']}" + (f" [{how}]" if how else "")
                        for c, how in store.chain(ent["id"]))
    lines.append(f"Found via: {chain}")
    feats = json.loads(ent["features"] or "{}").get("contrib", {})
    if feats:
        lines.append("Resolver signals: " + ", ".join(f"{k} {v:+.2f}" for k, v in feats.items()))
    on_it = [f"{n['rel']}: {n['etype']} {n['value']}" for n in store.neighbors(ent["id"], "out")][:max_items]
    raws = []
    for o in store.observations(ent["id"])[:5]:
        if o["raw_json"]:
            raws.append(f"{o['collector']}: {o['raw_json'][:600]}")
    body = "\n".join(lines)
    if on_it:
        body += "\n" + fence("profile", "\n".join(on_it))
    if raws:
        body += "\n" + fence("evidence", "\n".join(raws))
    return body


def known_selectors(store, limit: int = 40) -> list:
    return store.anchors()[:limit]


async def _call(engine, role, system, user, schema):
    if not engine.can_spend(EST_COST[role]):
        return None, "budget"
    engine._reserved += EST_COST[role]
    try:
        data, cost, model = await asyncio.to_thread(engine.llm.structured, role, system, user, schema)
        return (data, cost, model), None
    except Exception as e:  # API, refusal, truncation: record and carry on without this assessment
        log.warning("LLM %s call failed: %s", role, e)
        spent = getattr(e, "cost_usd", 0.0)
        if spent:  # billed even though unusable: keep spend honest
            engine.store.add_assessment(None, f"{role}_failed", "?", PROMPT_VERSION, {"error": str(e)[:300]}, spent)
        return None, f"{type(e).__name__}: {e}"
    finally:
        engine._reserved -= EST_COST[role]


async def adjudicate(engine) -> dict:
    st, cfg = engine.store, engine.cfg
    lo, hi = cfg.assess_band
    labels = st.labels()
    cands = [e for e in st.entities()
             if e["etype"] in ASSESSABLE and not e["is_subject"] and not e["is_third_party"]
             and e["id"] not in labels and lo <= e["confidence"] <= hi]
    cands.sort(key=lambda e: abs(e["confidence"] - cfg.threshold))  # most decision-relevant first
    return await _assess(engine, "resolver", RESOLVER_SYSTEM, RESOLVER_SCHEMA, cands, cfg.assess_max,
                         lambda e: f"Principal: {engine.resolver.principal}\nKnown selectors: "
                         + "; ".join(f"{a['etype']} {a['value']}" for a in known_selectors(st))
                         + "\n\n" + dossier(st, e))


async def challenge(engine) -> dict:
    st, cfg = engine.store, engine.cfg
    labels = st.labels()
    impactful = {EntityType.ACCOUNT.value, EntityType.ADDRESS.value, EntityType.PHONE.value,
                 EntityType.EMAIL.value, EntityType.PERSON.value}
    cands = [e for e in st.entities()
             if e["etype"] in impactful and not e["is_subject"] and not e["is_third_party"]
             and e["id"] not in labels and e["confidence"] >= cfg.threshold]
    cands.sort(key=lambda e: -e["confidence"])
    return await _assess(engine, "skeptic", SKEPTIC_SYSTEM, SKEPTIC_SCHEMA, cands, cfg.assess_max,
                         lambda e: f"Principal: {engine.resolver.principal}\n\n" + dossier(st, e))


async def _assess(engine, role, system, schema, cands, limit, make_prompt) -> dict:
    st = engine.store
    todo = []
    for e in cands:
        prev = st.latest_assessment(e["id"], role)
        fp = fingerprint(e)
        if prev and prev.get("fingerprint") == fp:
            continue
        todo.append((e, fp))
    stats = {"asked": 0, "skipped_budget": 0, "failed": 0, "unassessed": max(0, len(todo) - limit), "error": None}
    todo = todo[:limit]
    sem = asyncio.Semaphore(4)

    async def one(e, fp):
        async with sem:
            out, err = await _call(engine, role, system, make_prompt(e), schema)
        if out is None:
            stats["skipped_budget" if err == "budget" else "failed"] += 1
            if err != "budget":
                stats["error"] = stats["error"] or err[:200]
            return
        data, cost, model = out
        data["fingerprint"] = fp
        st.add_assessment(e["id"], role, model, PROMPT_VERSION, data, cost)
        stats["asked"] += 1

    await asyncio.gather(*(one(e, fp) for e, fp in todo))
    return stats


async def plan_pass(engine) -> dict:
    st = engine.store
    anchors = known_selectors(st)
    query_collectors = [c for c in engine.collectors.values() if EntityType.QUERY in c.consumes]
    queued = st.queued(30)
    findings = [e for e in st.entities() if not e["is_subject"] and not e["is_third_party"]
                and e["confidence"] >= engine.cfg.threshold][:60]
    done_queries = [e["value"] for e in st.entities() if e["etype"] == EntityType.QUERY.value]
    user = "\n".join([
        f"Principal: {engine.resolver.principal}",
        "Known selectors: " + "; ".join(f"{a['etype']} {a['value']}" for a in anchors),
        f"Budget left: ${engine.cfg.budget_usd - st.spend():.2f}",
        "Collectors loaded: " + ", ".join(f"{c.name} ({', '.join(sorted(t.value for t in c.consumes))})"
                                          for c in engine.collectors.values()),
        "Web search available: " + ("yes" if query_collectors else "no (propose no queries)"),
        "Queries already run: " + ("; ".join(done_queries) or "none"),
    ]) + "\n" + fence("evidence", "Findings so far:\n" + "\n".join(
        f"{e['etype']} {e['value']} ({e['confidence']:.2f})" for e in findings)) + "\n" + fence(
        "evidence", "Queued tasks:\n" + "\n".join(
            f"{t['id'][:8]} {t['collector']} on {t['etype']} {t['value']} (priority {t['priority']:.2f})"
            for t in queued))
    out, err = await _call(engine, "planner", PLANNER_SYSTEM, user, PLANNER_SCHEMA)
    if out is None:
        return {"planner": 0, "error": err}
    data, cost, model = out
    applied = apply_plan(engine, data, anchors, bool(query_collectors), queued)
    st.add_assessment(None, "planner", model, PROMPT_VERSION, {**data, "applied": applied}, cost)
    return {"planner": 1, **applied}


def grounded_anchor(text: str, anchors):
    """The seed/confirmed selector a query is about (whole-token match), or None."""
    low = text.lower()
    for a in anchors:
        if len(a["value"]) >= 4 and a["etype"] != EntityType.QUERY.value and re.search(
                r"(?<![\w@.])" + re.escape(a["value"].lower()) + r"(?![\w@])", low):
            return a
    return None


def add_query(engine, text: str, anchor, source: str, rationale: str) -> tuple[str, bool]:
    st = engine.store
    eid, new = st.upsert_entity(EntityType.QUERY.value, canonicalize(EntityType.QUERY, text), 0.9,
                                anchor["depth"] + 1)
    oid = st.add_observation(source, anchor["id"], eid, None, None, {"rationale": rationale[:300]})
    st.add_link(anchor["id"], eid, "PLANNER_QUERY", 0.9, oid, 0.9)
    engine.resolver.score(eid)
    return eid, new


def apply_plan(engine, data: dict, anchors, search_loaded: bool, queued) -> dict:
    """Enforce the planner's limits in code: grounded queries only, boosts only reorder."""
    st = engine.store
    applied = {"queries_added": 0, "queries_rejected": 0, "boosts": 0}
    for q in (data.get("queries") or [])[:8]:
        text = str(q.get("query", "")).strip()
        anchor = grounded_anchor(text, anchors)
        if not search_loaded or not text or len(text) > 200 or anchor is None:
            applied["queries_rejected"] += 1
            continue
        eid, new = add_query(engine, text, anchor, "planner", str(q.get("rationale", "")))
        engine.schedule(eid)
        applied["queries_added"] += int(new)
    ids = {t["id"][:8]: t for t in queued}
    for b in (data.get("boosts") or [])[:20]:
        t = ids.get(str(b.get("task", ""))[:8])
        try:
            boost = max(-1.0, min(1.0, float(b.get("boost", 0))))
        except (TypeError, ValueError):
            continue
        if t and st.boost_task(t["entity_id"], t["collector"], boost):
            applied["boosts"] += 1
    st.conn.commit()
    return applied


async def run_passes(engine, plan: bool = True) -> dict:
    stats = {}
    r = await adjudicate(engine)
    stats["resolver_asked"] = r["asked"]
    engine.resolver.rescore_all()
    s = await challenge(engine)
    stats["skeptic_asked"] = s["asked"]
    engine.resolver.rescore_all()
    p = await plan_pass(engine) if plan else {}
    stats["planner_queries"] = p.get("queries_added", 0)
    stats["planner_boosts"] = p.get("boosts", 0)
    perr = p.get("error")
    stats["failed"] = r["failed"] + s["failed"] + (1 if perr and perr != "budget" else 0)
    stats["skipped_budget"] = r["skipped_budget"] + s["skipped_budget"] + (1 if perr == "budget" else 0)
    stats["unassessed"] = r["unassessed"] + s["unassessed"]
    stats["error"] = r["error"] or s["error"] or (perr if perr != "budget" else None)
    return stats
