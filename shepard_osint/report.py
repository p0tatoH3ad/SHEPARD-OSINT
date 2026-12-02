"""Reporter: risks and remediation first, then attributed findings with reasons and
provenance chains, then what still needs review, then an honest coverage section.

Everything that came from a fetched source is rendered as an inert code span, so
scraped text cannot forge headings, links, images (tracking pixels) or HTML.
The report states plainly when coverage is incomplete: collectors that did not
run, tasks that failed, were truncated, were skipped for budget, or are still queued.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict

from .db import INCOMPLETE_STATUSES, Store
from .exports import changes
from .resolve import explain
from .risk import assess_risks

SECTION_ORDER = ["Breach", "Account", "Email", "Phone", "Address", "Username", "Domain", "Person",
                 "Organization", "URL", "Image", "Query"]
_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]+")


def code(value) -> str:
    """Render untrusted text as a single-line inline code span (CommonMark-safe)."""
    s = _CTRL.sub(" ", str(value)).strip().replace("|", "\\|")  # a bare | would split a table cell
    fence = "`"
    while fence in s:
        fence += "`"
    pad = " " if s.startswith("`") or s.endswith("`") or not s else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _note(row) -> dict:
    try:
        return json.loads(row["note"]) if row["note"] else {}
    except ValueError:
        return {}


def _threshold(run) -> float:
    try:
        return float(json.loads(run["config"]).get("threshold", 0.7)) if run else 0.7
    except (ValueError, TypeError):
        return 0.7


def render(store: Store, max_per_section: int = 50) -> str:
    eng = store.engagement()
    if eng is None:
        raise RuntimeError("No engagement in this database.")
    run = store.last_run()
    t = _threshold(run)
    labels = store.labels()
    counts = store.task_counts()
    ents = store.entities()

    def attributed(e) -> bool:
        v = labels.get(e["id"])
        if v in ("rejected", "namesake") or e["is_third_party"]:
            return False
        return bool(e["is_subject"] or v == "confirmed" or e["confidence"] >= t)

    out = [f"# Exposure report: {code(eng['principal_name'])}", "",
           f"- Engagement: {code(eng['id'])}",
           f"- Created: {eng['created_at'][:19]} · Retention until: {eng['retention_until']}",
           f"- Consent document SHA-256: {code(eng['consent_sha256'])}",
           f"- Spend: ${store.spend():.2f} · Attribution threshold: {t:.2f} · "
           f"Analyst labels: {len(labels)}", ""]

    incomplete = {s: counts[s] for s in INCOMPLETE_STATUSES if counts.get(s)}
    skipped = json.loads(run["collectors_skipped"]) if run else {}
    llm_gaps = _llm_gaps(run)
    if run is None:
        out += ["> **NO COLLECTION RUN RECORDED.** This report reflects seeds only.", ""]
    elif incomplete or skipped or llm_gaps:
        parts = [f"{n} {s.replace('_', ' ')}" for s, n in incomplete.items()]
        if skipped:
            parts.append(f"{len(skipped)} collector(s) did not run")
        parts += [f"{n} LLM assessment(s) {k.replace('_', ' ')}" for k, n in llm_gaps.items()]
        out += [f"> **INCOMPLETE COVERAGE:** {', '.join(parts)}. Absence of a finding below is "
                "not evidence of absence. See *Coverage*.", ""]

    # ---- risks --------------------------------------------------------------
    risks = assess_risks(store, t)
    out += ["## Risks and remediation", ""]
    if not risks:
        out += ["No risk rules triggered on attributed findings.", ""]
    names = {e["id"]: e for e in ents}
    for i, r in enumerate(risks, 1):
        out += [f"### {i}. [{r.severity.upper()}] {r.title}", "", r.detail, ""]
        shown = [names[x] for x in r.entities if x in names][:8]
        if shown:
            out.append("Findings: " + ", ".join(f"{e['etype']} {code(e['value'])}" for e in shown)
                       + (f" and {len(r.entities) - len(shown)} more" if len(r.entities) > len(shown) else ""))
            out.append("")
        out += [f"- {step}" for step in r.remediation] + [""]

    # ---- changes ------------------------------------------------------------
    diff = changes(store)
    if diff and (diff["new"] or diff["gone"]):
        out += ["## Changes since the previous run", ""]
        new_attr = [e for e in diff["new"] if attributed(e)]
        out.append(f"- New: {len(diff['new'])} entities ({len(new_attr)} attributed to the principal)")
        out += [f"  - {e['etype']} {code(e['value'])} ({e['confidence']:.2f})" for e in new_attr[:20]]
        out.append(f"- No longer found where previously seen: {len(diff['gone'])}")
        out += [f"  - {e['etype']} {code(e['value'])}" for e in diff["gone"][:20]]
        out.append("")

    # ---- summary + findings -------------------------------------------------
    by_type: dict[str, list] = defaultdict(list)
    for e in ents:
        by_type[e["etype"]].append(e)
    out += ["## Summary", "", "| Type | Attributed | Leads below threshold | Third party / namesake |",
            "|---|---|---|---|"]
    for typ in SECTION_ORDER:
        rows = by_type.get(typ, [])
        if rows:
            a = sum(1 for e in rows if attributed(e))
            third = sum(1 for e in rows if e["is_third_party"] or labels.get(e["id"]) in ("rejected", "namesake"))
            out.append(f"| {typ} | {a} | {len(rows) - a - third} | {third} |")
    out.append("")

    out += ["## Findings attributed to the principal", "",
            f"Confidence is the resolver's estimate that the item belongs to the principal "
            f"(shown when >= {t:.2f}, or seeded, or analyst-confirmed). Reasons list the strongest signals.", ""]
    for typ in SECTION_ORDER:
        rows = [e for e in by_type.get(typ, []) if attributed(e)]
        if not rows:
            continue
        out += [f"### {typ}", ""]
        for e in rows[:max_per_section]:
            out += _entity_lines(store, e, labels)
        if len(rows) > max_per_section:
            out.append(f"- *…{len(rows) - max_per_section} more {typ} findings in the database.*")
        out.append("")

    # ---- associates -----------------------------------------------------------
    assoc = store.associates()
    if assoc:
        out += ["## Associates (recorded, not investigated)", "",
                "Third parties linked to the principal. Their selectors are logged with provenance but "
                "nothing further was collected about them. `associates --show` lists the selectors.", "",
                "| Associate | Relationship | Set by | Selectors on file | Basis |", "|---|---|---|---|---|"]
        for a in assoc:
            kinds = Counter(e["etype"] for e in store.associate_entities(a["id"]))
            summary = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "none"
            out.append(f"| {code(a['name'])} | {a['relationship'].replace('_', ' ')} | {a['set_by']} | "
                       f"{summary} | {code(a['basis'] or '')} |")
        unassigned = store.conn.execute(
            "SELECT COUNT(*) FROM entity WHERE is_third_party=1 AND associate_id IS NULL "
            "AND merged_into IS NULL AND etype IN ('Person','Account','Email','Phone','Username')").fetchone()[0]
        if unassigned:
            out.append("")
            out.append(f"{unassigned} other third-party selectors are not yet attributed to a person "
                       "(assign with `associate <id> --name ... --relationship ...`).")
        out.append("")

    # ---- review queue ---------------------------------------------------------
    review = sorted((e for e in ents if not e["is_subject"] and e["id"] not in labels and not e["is_third_party"]
                     and 0.3 <= e["confidence"] < 0.95 and e["etype"] != "Query"),
                    key=lambda e: abs(e["confidence"] - t))[:15]
    if review:
        out += ["## Needs analyst review", "",
                "Closest to the threshold, so a label here changes the most. Label with "
                "`label <id> --verdict confirmed|rejected|namesake`.", ""]
        for e in review:
            out.append(f"- `{e['id'][:8]}` {e['etype']} {code(e['value'])} · {e['confidence']:.2f}"
                       f" · {code(explain(e['features']) or 'no signals')}")
        out.append("")

    out += _coverage(store, run, skipped)
    return "\n".join(out)


def _entity_lines(store: Store, e, labels) -> list[str]:
    flags = []
    if e["is_subject"]:
        flags.append("seed")
    if labels.get(e["id"]):
        flags.append(f"analyst: {labels[e['id']]}")
    skeptic = store.latest_assessment(e["id"], "skeptic")
    if skeptic and skeptic.get("verdict") == "doubtful":
        flags.append("CONTESTED")
    why = explain(e["features"])
    lines = [f"- {code(e['value'])}  \n  *`{e['id'][:8]}` · confidence {e['confidence']:.2f} · "
             f"sources {store.corroboration(e['id'])} · hop {e['depth']}"
             + (f" · {' · '.join(flags)}" if flags else "") + "*"]
    if why and not e["is_subject"]:
        lines.append(f"  Why: {code(why)}")
    if skeptic and skeptic.get("verdict") == "doubtful":
        alts = "; ".join(map(str, skeptic.get("alternative_explanations", [])))[:300]
        lines.append(f"  Skeptic: {code(alts)}")
    if e["etype"] == "Breach":
        obs = store.conn.execute(
            "SELECT raw_json FROM observation WHERE output_entity=? AND raw_json IS NOT NULL LIMIT 1",
            (e["id"],)).fetchone()
        raw = json.loads(obs["raw_json"]) if obs else {}
        classes = raw.get("DataClasses") if isinstance(raw.get("DataClasses"), list) else []
        lines.append(f"  Breach date: {code(raw.get('BreachDate') or '?')} · Data exposed: "
                     f"{code(', '.join(map(str, classes)) or '?')}")
    if not e["is_subject"]:
        chain = store.chain(e["id"])
        path = "".join((f" →[{code(how)}] " if how else "") + f"{c['etype']} {code(c['value'])}"
                       for c, how in chain)
        lines.append(f"  Chain: {path}")
    return lines


def _llm_gaps(run) -> dict:
    """LLM work that failed, was skipped for budget, or was left unassessed (over --assess-max)."""
    if not run or not run["result"]:
        return {}
    tot = Counter()
    for s in json.loads(run["result"]).get("llm") or []:
        tot.update({k: v for k, v in s.items() if k in ("failed", "skipped_budget", "unassessed")
                    and isinstance(v, int)})
    return {k: v for k, v in tot.items() if v}


def _coverage(store: Store, run, skipped: dict) -> list[str]:
    out = ["## Coverage", ""]
    if run:
        loaded = json.loads(run["collectors_loaded"])
        out.append(f"Last run {run['started_at'][:19]} → {(run['finished_at'] or 'did not finish')[:19]} · "
                   f"collectors: {', '.join(loaded) or 'none'}")
        result = json.loads(run["result"]) if run["result"] else {}
        if result.get("max_tasks_hit"):
            out.append("- **Run stopped at its task limit**; queued tasks remain. Re-run to continue.")
        if result.get("aborted"):
            out.append(f"- **Run aborted:** {code(result['aborted'])}")
        llm = result.get("llm") or []
        if llm:
            tot = Counter()
            for s in llm:
                tot.update({k: v for k, v in s.items() if isinstance(v, int)})
            out.append(f"- LLM passes: {tot['resolver_asked']} adjudications, {tot['skeptic_asked']} skeptic "
                       f"reviews, {tot['planner_queries']} planner queries"
                       + (f", **{tot['failed']} failed**" if tot["failed"] else "")
                       + (f", **{tot['skipped_budget']} skipped for budget**" if tot["skipped_budget"] else "")
                       + (f", **{tot['unassessed']} not assessed (raise --assess-max)**" if tot["unassessed"] else ""))
            errors = [s.get("error") for s in llm if s.get("error")]
            if errors:
                out.append(f"  First LLM error: {code(errors[0])}")
        elif not result.get("llm_on"):
            out.append("- LLM passes were off (run with `--llm` to enable extraction, adjudication, "
                       "skeptic review and planning).")
        for name, msg in sorted((result.get("limitations") or {}).items()):
            out.append(f"- Limitation, `{name}`: {code(msg)}")
        out.append("")
    if skipped:
        out += ["**Collectors that did not run** (their selector types were not checked by them):", ""]
        out += [f"- `{name}`: {code(reason)}" for name, reason in sorted(skipped.items())] + [""]

    rows = store.conn.execute(
        "SELECT collector, status, COUNT(*) n, COALESCE(SUM(hits),0) h FROM task GROUP BY collector, status"
    ).fetchall()
    if rows:
        table: dict[str, Counter] = defaultdict(Counter)
        for r in rows:
            table[r["collector"]][r["status"]] += r["n"]
            table[r["collector"]]["hits"] += r["h"]
        cols = ["done", "partial", "error", "skipped_budget", "skipped_policy", "queued", "running"]
        out += ["| Collector | " + " | ".join(cols) + " | hits |", "|---" * (len(cols) + 2) + "|"]
        for name in sorted(table):
            out.append(f"| {name} | " + " | ".join(str(table[name][c]) for c in cols) + f" | {table[name]['hits']} |")
        out.append("")

    where = "WHERE t.status IN ('partial','error','skipped_budget')"
    total = store.conn.execute(f"SELECT COUNT(*) FROM task t {where}").fetchone()[0]
    problems = store.conn.execute(
        f"SELECT t.*, e.etype, e.value FROM task t JOIN entity e ON e.id=t.entity_id {where} "
        "ORDER BY t.status, t.collector LIMIT 100"
    ).fetchall()
    if problems:
        out += ["**Tasks with incomplete results:**", ""]
        for t in problems:
            detail = t["error"] or "; ".join(_note(t).get("warnings", [])) or t["status"]
            out.append(f"- {t['status']} · `{t['collector']}` on {t['etype']} {code(t['value'])}: {code(detail)}")
        if total > len(problems):
            out.append(f"- *…and {total - len(problems)} more (see the `task` table).*")
        out.append("")

    reasons = store.conn.execute(
        "SELECT pivot_status, etype, COUNT(*) n FROM entity "
        "WHERE merged_into IS NULL AND pivot_status IS NOT NULL "
        "AND pivot_status NOT IN ('scheduled','subject','ok','anchor') "
        "GROUP BY pivot_status, etype ORDER BY pivot_status, n DESC"
    ).fetchall()
    if reasons:
        out += ["**Found but not investigated further** (pivot rules):", ""]
        out += [f"- {r['pivot_status'].replace('_', ' ')}: {r['n']} {r['etype']}" for r in reasons] + [""]
    return out
