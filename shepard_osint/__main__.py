"""CLI: shepard [--db ENGAGEMENT] <command> ...   (or: python -m shepard_osint ...)

ENGAGEMENT is a name (`jdoe`, in the engagements folder) or a path to the engagement's .db file.
New here? `shepard doctor`, then `shepard demo`, then `shepard new`.

Exit codes: 0 ok · 1 error · 3 run finished but coverage is incomplete (see report).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .collectors import ALL, LLM_COLLECTORS
from .db import INCOMPLETE_STATUSES, VERDICTS, Store
from .engine import Engine, EngineConfig, evidence_dir_for
from .evidence import EvidenceStore
from .fsutil import restrict_file
from .models import RELATIONSHIPS, EntityType
from .report import render
from .resolve import explain

SEED_FLAGS = {
    "email": EntityType.EMAIL, "phone": EntityType.PHONE, "username": EntityType.USERNAME,
    "domain": EntityType.DOMAIN, "name": EntityType.PERSON, "address": EntityType.ADDRESS,
}
EXIT_INCOMPLETE = 3
NO_DB = {"tune", "health", "face-setup", "doctor", "demo", "setup", "keys", "new", "start", "unlock"}
# Commands an AI agent's shell may run (tripwire behind the deny rules; see paths.in_agent_shell).
AGENT_OK = {"mcp", "doctor", "status", "entities", "review", "queue", "report", "verify", "associates"}
WRITERS = {"seed", "label", "merge", "close", "seal", "associate", "biometrics", "faces"}  # not during a run


def load_collectors(names: str | None, llm_on: bool = False) -> tuple[list, dict[str, str]]:
    wanted = [n.strip() for n in names.split(",")] if names else list(ALL)
    unknown = [n for n in wanted if n not in ALL]
    if unknown:
        raise ValueError(f"Unknown collector(s): {', '.join(unknown)}. Available: {', '.join(ALL)}")
    loaded, skipped = [], {}
    for n in ALL:
        if n not in wanted:
            skipped[n] = "not selected (--collectors)"
            continue
        if n in LLM_COLLECTORS and not llm_on:
            skipped[n] = "LLM passes off (use --llm)"
            continue
        c = ALL[n]()
        ok, why = c.available()
        if ok:
            loaded.append(c)
        else:
            skipped[n] = why
            print(f"[skip] {n}: {why}", file=sys.stderr)
    return loaded, skipped


def make_llm(args):
    if not getattr(args, "llm", False):
        return None
    from .llm import LLM
    ok, why = LLM.available()
    if not ok:
        raise RuntimeError(f"--llm requested but unavailable: {why}")
    return LLM()


def engine_config(args) -> EngineConfig:
    return EngineConfig(
        max_depth=getattr(args, "max_depth", 3), threshold=getattr(args, "threshold", 0.7),
        strong_threshold=getattr(args, "strong_threshold", 0.9),
        budget_usd=getattr(args, "budget", 10.0), workers=getattr(args, "workers", 4),
        max_tasks=getattr(args, "max_tasks", 1000), retry_failed=getattr(args, "retry_failed", False),
        rounds=getattr(args, "rounds", 3) if getattr(args, "llm", False) else 1,
        assess_max=getattr(args, "assess_max", 25),
    )


def build_engine(store: Store, db: Path, args) -> Engine:
    from .config import load_user_keys
    load_user_keys()
    cfg = engine_config(args)
    llm = make_llm(args)
    loaded, skipped = load_collectors(getattr(args, "collectors", None), llm is not None)
    return Engine(store, EvidenceStore(evidence_dir_for(db)), loaded, cfg, skipped, llm=llm)


def purge(db: Path) -> list[Path]:
    from .seal import report_files, sealed_path
    targets = [db, Path(str(db) + "-journal"), Path(str(db) + ".lock"), evidence_dir_for(db), sealed_path(db),
               *report_files(db)]
    removed = []
    for t in targets:
        if t.is_dir():
            shutil.rmtree(t)
            removed.append(t)
        elif t.exists():
            t.unlink()
            removed.append(t)
    return removed


def _run_args(r):
    r.add_argument("--collectors", help="comma-separated; default all available")
    r.add_argument("--max-depth", type=int, default=3)
    r.add_argument("--threshold", type=float, default=0.7, help="attribution threshold for pivots and reporting")
    r.add_argument("--strong-threshold", type=float, default=0.9,
                   help="weak selectors at or above this need no second source")
    r.add_argument("--budget", type=float, default=10.0,
                   help="cap in USD on paid data sources and harness LLM calls (default 10)")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--max-tasks", type=int, default=1000, help="task limit for this run")
    r.add_argument("--retry-failed", action="store_true", help="requeue error/partial/budget-skipped tasks")
    r.add_argument("--llm", action="store_true",
                   help="enable LLM extraction, adjudication, skeptic and planner (sends data to the Anthropic API)")
    r.add_argument("--rounds", type=int, default=3, help="queue drains separated by LLM passes (with --llm)")
    r.add_argument("--assess-max", type=int, default=25, help="entities per LLM resolver/skeptic pass")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shepard", description="SHEPARD-OSINT: consented digital exposure assessments. "
                                "New here? Run `shepard doctor`, then `shepard demo`, then `shepard new`.")
    p.add_argument("--db", help="engagement name (e.g. jdoe) or path to its .db file")
    p.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="check what is installed and configured, with fix commands")
    d.add_argument("--json", action="store_true")
    dm = sub.add_parser("demo", help="explore the UI and client PDF on a fictional engagement (offline)")
    dm.add_argument("--no-ui", action="store_true", help="build the demo and its PDF without opening the UI")
    st = sub.add_parser("setup", help="install optional tools (asks before each): maigret holehe faces exiftool")
    st.add_argument("components", nargs="*")
    st.add_argument("--yes", action="store_true", help="pre-approve the components named on the command line")
    k = sub.add_parser("keys", help="API keys in the OS credential store: list | set NAME | rm NAME | migrate")
    k.add_argument("action", choices=["list", "set", "rm", "migrate"])
    k.add_argument("name", nargs="?")
    sub.add_parser("new", help="guided: create an engagement (consent to sign, seeds, optional keys and faces)")
    sa = sub.add_parser("start", help="open the live UI and Claude Code for an engagement, ready for /investigate")
    sa.add_argument("engagement", help="engagement name or path")
    sa.add_argument("--budget", type=float, default=10.0, help="USD cap on paid data sources (default 10)")
    sa.add_argument("--permission-mode", default="manual", choices=["manual", "acceptEdits", "plan", "auto"])
    sa.add_argument("--no-ui", action="store_true")
    un = sub.add_parser("unlock", help="remove an engagement lock left by a session that crashed")
    un.add_argument("engagement")

    i = sub.add_parser("init", help="create an engagement bound to a signed consent document")
    i.add_argument("--principal", required=True)
    i.add_argument("--consent", required=True, type=Path)
    i.add_argument("--retention-days", type=int, default=90)

    s = sub.add_parser("seed", help="add known selectors for the principal")
    for flag in SEED_FLAGS:
        s.add_argument(f"--{flag}", action="append", default=[])
    s.add_argument("--photo", action="append", default=[], type=Path,
                   help="a photo of the principal (reference face; needs biometric consent)")

    sub.add_parser("face-setup", help="download and verify the face-matching models (OpenCV Zoo, pinned)")
    bio = sub.add_parser("biometrics", help="face matching consent: show, grant (--consent DOC) or --revoke")
    bio.add_argument("--consent", type=Path, help="the principal's signed consent to biometric (face) processing")
    bio.add_argument("--revoke", action="store_true", help="turn face matching off and delete all face results")
    sub.add_parser("faces", help="cross-reference collected photos against the principal's reference faces")

    _run_args(sub.add_parser("run", help="run the pivot queue until empty or limits are hit"))
    m = sub.add_parser("monitor", help="re-run sources older than --stale-days, then run (continuous monitoring)")
    m.add_argument("--stale-days", type=float, default=7.0)
    _run_args(m)

    mc = sub.add_parser("mcp", help="serve this engagement as MCP tools for an LLM investigator (stdio)")
    mc.add_argument("--collectors", help="comma-separated; default all available")
    mc.add_argument("--budget", type=float, default=10.0, help="cap in USD on paid data sources (default 10)")
    mc.add_argument("--max-depth", type=int, default=4)
    mc.add_argument("--agent-floor", type=float, default=0.3,
                    help="lowest confidence the agent may investigate from")

    ui = sub.add_parser("ui", help="live local web view of the engagement (read-only, updates in real time)")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")

    sub.add_parser("status")
    rep = sub.add_parser("report", help="analyst report (Markdown) or client report (--pdf / --out x.pdf|x.html)")
    rep.add_argument("--out", type=Path, help=".md (default: print), .pdf or .html")
    rep.add_argument("--pdf", action="store_true", help="write the client PDF beside the database")
    rep.add_argument("--no-screenshots", action="store_true", help="client report without page screenshots")
    rep.add_argument("--max-screenshots", type=int, default=40)

    e = sub.add_parser("entities", help="list entities with ids, scores and reasons")
    e.add_argument("--type")
    e.add_argument("--min", type=float, default=0.0)
    e.add_argument("--search")
    e.add_argument("--limit", type=int, default=100)
    rv = sub.add_parser("review", help="entities whose label would most change the picture")
    rv.add_argument("--limit", type=int, default=20)
    lb = sub.add_parser("label", help="record an analyst verdict on an entity (id, id prefix or Type:value)")
    lb.add_argument("ref")
    lb.add_argument("--verdict", required=True, choices=VERDICTS)
    lb.add_argument("--note")
    lb.add_argument("--analyst")
    mg = sub.add_parser("merge", help="merge entity SRC into DST (same real-world thing)")
    mg.add_argument("src")
    mg.add_argument("dst")
    asc = sub.add_parser("associates", help="third parties linked to the principal (logged, never expanded)")
    asc.add_argument("--show", action="store_true", help="list each associate's selectors")
    asg = sub.add_parser("associate", help="attribute a third-party entity (and what was found through it) "
                                           "to a named associate")
    asg.add_argument("ref")
    asg.add_argument("--name", required=True)
    asg.add_argument("--relationship", required=True, choices=RELATIONSHIPS)
    asg.add_argument("--note")
    q = sub.add_parser("queue", help="show the highest-priority queued tasks")
    q.add_argument("--limit", type=int, default=30)

    t = sub.add_parser("tune", help="refit resolver weights from analyst labels in one or more engagement DBs")
    t.add_argument("dbs", nargs="+", type=Path)
    t.add_argument("--min-labels", type=int, default=20)
    t.add_argument("--dry-run", action="store_true")
    b = sub.add_parser("bench", help="run a canary persona end to end and score it")
    b.add_argument("persona", type=Path)
    b.add_argument("--keep-db", type=Path, help="keep the labelled run (training data for tune)")
    _run_args(b)
    h = sub.add_parser("health", help="flag Maigret sites that claim random usernames")
    h.add_argument("--samples", type=int, default=2)

    sub.add_parser("verify", help="re-hash every evidence file")
    mf = sub.add_parser("manifest", help="write a hash-chained evidence manifest")
    mf.add_argument("--out", type=Path, required=True)
    ex = sub.add_parser("export", help="write nodes.csv / edges.csv / graph.json")
    ex.add_argument("--out", type=Path, required=True)
    se = sub.add_parser("seal", help="encrypt the engagement (DB + evidence) at rest and remove plaintext")
    se.add_argument("--backend", choices=["aesgcm", "dpapi"])
    sub.add_parser("unseal", help="decrypt a sealed engagement for use")

    sub.add_parser("close", help="mark the engagement closed; no further collection")
    pg = sub.add_parser("purge", help="delete the engagement DB, evidence and sealed copy")
    pg.add_argument("--yes", action="store_true", help="confirm permanent deletion")
    pg.add_argument("--before-retention", action="store_true", help="allow purge before the retention date")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.DEBUG if args.verbose > 1 else logging.INFO if args.verbose else logging.WARNING
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")
    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to a legacy codepage
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass
    from .paths import in_agent_shell, resolve_engagement
    try:
        if in_agent_shell() and args.cmd not in AGENT_OK:
            raise RuntimeError(f"`{args.cmd}` is for the analyst's own terminal, not an AI agent's shell. "
                               "Agents work through the harness's MCP tools.")
        if args.db is not None:
            args.db = resolve_engagement(args.db)
        if args.cmd in NO_DB:
            return _dispatch_global(args)
        if args.cmd == "bench":
            return _bench(args)
        if args.db is None and args.cmd == "mcp" and os.environ.get("OSINT_ENGAGEMENT_DB"):
            args.db = Path(os.environ["OSINT_ENGAGEMENT_DB"])
        if args.db is None:
            raise ValueError(f"--db is required for {args.cmd}")
        from .seal import sealed_path
        if args.cmd == "unseal":
            from .seal import unseal
            unseal(args.db, evidence_dir_for(args.db))
            print(f"Unsealed {args.db}")
            return 0
        if args.cmd == "init":
            if not args.consent.is_file():
                raise FileNotFoundError(f"Consent document not found: {args.consent}")
            if not args.db.parent.is_dir():
                raise FileNotFoundError(f"Folder does not exist: {args.db.parent}")
            if args.db.exists() or sealed_path(args.db).exists():
                raise RuntimeError(f"{args.db} already exists; use one database per engagement.")
            if args.retention_days < 1:  # validate before the DB file is created
                raise ValueError("--retention-days must be at least 1")
        elif args.cmd == "purge":
            if Path(str(args.db) + ".lock").exists():
                raise RuntimeError("A run holds the engagement lock; stop it (or delete a stale lock) before purging.")
            if not args.db.exists():
                if sealed_path(args.db).exists():
                    return _purge_sealed(args)
                raise FileNotFoundError(f"No engagement database at {args.db}.")
        elif not args.db.exists():
            if sealed_path(args.db).exists():
                raise RuntimeError(f"{args.db} is sealed. Run `unseal` first.")
            raise FileNotFoundError(f"No engagement database at {args.db}. Run init first.")
        if args.cmd in WRITERS and Path(str(args.db) + ".lock").exists():
            raise RuntimeError(f"A run holds the engagement lock; wait for it to finish before `{args.cmd}`.")

        store = Store(args.db)
        restrict_file(args.db)
        try:
            return _dispatch(args, store)
        finally:
            store.close()
    except (RuntimeError, ValueError, OSError, sqlite3.Error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


def _purge_sealed(args) -> int:
    if not args.yes:
        raise RuntimeError("Purge permanently deletes the sealed engagement. Re-run with --yes.")
    if not args.before_retention:
        raise RuntimeError("The retention date of a sealed engagement cannot be read without unsealing; "
                           "unseal it, or pass --before-retention to purge anyway.")
    for path in purge(args.db):
        print(f"deleted {path}")
    return 0


def _dispatch_global(args) -> int:
    from . import evaluate
    if args.cmd == "tune":
        rep = evaluate.tune(args.dbs, args.min_labels, dry_run=args.dry_run)
        print(json.dumps(rep, indent=2))
        return 0
    if args.cmd == "doctor":
        from .doctor import run
        return run(args.json)
    if args.cmd == "demo":
        from . import demo
        print("Building a fictional demo engagement (offline)...")
        db = demo.build()
        out = demo.pdf(db)
        print(f"Demo engagement: {db}\nDemo client report: {out or 'skipped (no Edge/Chrome found)'}")
        if not args.no_ui:
            from .ui.server import run_ui
            run_ui(db, 8766, True)
        return 0
    if args.cmd == "setup":
        from .installer import setup
        return setup(args.components, args.yes)
    if args.cmd == "keys":
        from . import keycmd
        if args.action in ("set", "rm") and not args.name:
            raise ValueError(f"`shepard keys {args.action}` needs a key name, e.g. BRAVE_API_KEY")
        {"list": lambda: keycmd.list_keys(), "set": lambda: keycmd.set_key(args.name),
         "rm": lambda: keycmd.remove(args.name), "migrate": lambda: keycmd.migrate()}[args.action]()
        return 0
    if args.cmd == "new":
        from .wizard import run
        return run()
    if args.cmd == "start":
        from .start import start
        return start(resolve_engagement(args.engagement), args.budget, args.permission_mode, not args.no_ui)
    if args.cmd == "unlock":
        from .paths import clear_stale_lock
        db = resolve_engagement(args.engagement)
        print(f"{'Removed the stale lock on' if clear_stale_lock(db) else 'No lock on'} {db}")
        return 0
    if args.cmd == "face-setup":
        from . import faces
        for line in faces.setup_models():
            print(line)
        py = faces.find_python()
        print(f"OpenCV Python: {' '.join(py)}" if py else
              "No Python with OpenCV found: py -3.12 -m pip install opencv-python-headless "
              "(or set SHEPARD_OSINT_FACE_PYTHON to a python that has it)")
        return 0 if py else 1
    if args.cmd == "health":
        from .collectors.maigret import Maigret
        m = Maigret()
        ok, why = m.available()
        if not ok:
            raise RuntimeError(why)
        print(json.dumps(asyncio.run(evaluate.health(m, args.samples)), indent=2))
        return 0
    return 1


def _bench(args) -> int:
    from . import evaluate
    llm = make_llm(args)
    loaded, skipped = load_collectors(args.collectors, llm is not None)
    cfg = engine_config(args)
    res = asyncio.run(evaluate.bench(args.persona, loaded, cfg, keep_db=args.keep_db, skipped=skipped, llm=llm))
    print(json.dumps(res, indent=2))
    return EXIT_INCOMPLETE if res["incomplete"] else 0


def _dispatch(args, store: Store) -> int:
    if args.cmd == "init":
        eid = store.create_engagement(args.principal, args.consent, args.retention_days)
        print(f"Engagement {eid} created at {args.db}")
        return 0
    if store.engagement() is None:
        raise RuntimeError("Database has no engagement; re-run init with a new database.")

    if args.cmd == "seed":
        eng = Engine(store, EvidenceStore(evidence_dir_for(args.db)), [], EngineConfig())
        n = 0
        for flag, etype in SEED_FLAGS.items():
            for v in getattr(args, flag):
                eng.seed(etype, v)
                n += 1
        if args.photo:
            from . import faces
            for p in args.photo:
                faces.seed_photo(eng, p)
                n += 1
        print(f"Seeded {n} selectors. Run `run` to collect.")
    elif args.cmd in ("run", "monitor"):
        engine = build_engine(store, args.db, args)
        if args.cmd == "monitor":
            if args.stale_days < 0:
                raise ValueError("--stale-days must be >= 0")
            cutoff = (datetime.now(timezone.utc) - timedelta(days=args.stale_days)).isoformat(timespec="microseconds")
            print(f"Re-checking {store.requeue_stale(cutoff)} sources older than {args.stale_days} days")
        counts = asyncio.run(engine.run())
        print(f"Run finished: {counts} · spend ${store.spend():.2f} · entities {len(store.entities())}")
        incomplete = {s: counts[s] for s in INCOMPLETE_STATUSES if counts.get(s)}
        llm_gaps = engine.llm_incomplete()
        if incomplete or engine.skipped or llm_gaps:
            detail = {**incomplete, **({"collectors_not_run": sorted(engine.skipped)} if engine.skipped else {}),
                      **({"llm": llm_gaps} if llm_gaps else {})}
            print(f"Coverage incomplete: {detail}. See the report's Coverage section.", file=sys.stderr)
            return EXIT_INCOMPLETE
    elif args.cmd == "status":
        eng = store.engagement()
        state = "closed" if eng["closed_at"] else "expired" if store.retention_expired() else "open"
        print(f"{eng['principal_name']} · {state} · tasks {store.task_counts()} · entities {len(store.entities())}"
              f" · labels {len(store.labels())} · spend ${store.spend():.2f}")
    elif args.cmd == "report" and (args.pdf or (args.out and args.out.suffix.lower() in (".pdf", ".html", ".htm"))):
        from .briefing import generate
        out = args.out or args.db.with_name(args.db.stem + "-report.pdf")
        print("Building the client report" + ("" if args.no_screenshots else " (capturing page screenshots)") + "...")
        res = generate(store, out, screenshots=not args.no_screenshots, max_shots=args.max_screenshots)
        print(f"Report written to {res['path']}: {res['findings']} findings, {res['risks']} risks"
              + ("" if args.no_screenshots else f", {res['screenshots']}/{res['screenshots_wanted']} screenshots"))
    elif args.cmd == "report":
        md = render(store)
        if args.out:
            args.out.write_text(md, encoding="utf-8")
            restrict_file(args.out)
            print(f"Report written to {args.out}")
        else:
            print(md)
    elif args.cmd == "biometrics":
        from . import faces
        if args.consent and args.revoke:
            raise ValueError("use --consent or --revoke, not both")
        if args.revoke:
            n = faces.revoke_consent(store)
            _rescore(store)
            print(f"Face matching off; {n} face results deleted and scores updated.")
        elif args.consent:
            c = faces.grant_consent(store, args.consent)
            print(f"Biometric consent recorded ({c['document_sha256'][:16]}...). Face matching is on for this "
                  "engagement; it runs after each round, or now with `faces`.")
        c = faces.consent_status(store)
        ok, why = faces.available(store)
        print(f"Biometric consent: {'on, ' + c['granted_at'][:19] if c else 'off'} · "
              f"face matching {'ready' if ok else 'not ready: ' + why}")
    elif args.cmd == "faces":
        from . import faces
        res = faces.face_pass(store, EvidenceStore(evidence_dir_for(args.db)))
        if res.get("compared") or res.get("cleared"):
            _rescore(store)
        print(json.dumps(res, indent=2))
    elif args.cmd == "entities":
        rows = [e for e in store.entities() if (not args.type or e["etype"].lower() == args.type.lower())
                and e["confidence"] >= args.min and (not args.search or args.search.lower() in e["value"].lower())]
        labels = store.labels()
        for e in rows[: args.limit]:
            print(f"{e['id'][:8]}  {e['confidence']:.2f}  {e['etype']:<12} {e['value'][:80]}"
                  f"  [{labels.get(e['id']) or e['pivot_status'] or ''}]  {explain(e['features'])}")
        print(f"({len(rows)} matching)")
    elif args.cmd == "review":
        labels = store.labels()
        cands = sorted((e for e in store.entities() if not e["is_subject"] and e["id"] not in labels
                        and not e["is_third_party"] and 0.3 <= e["confidence"] < 0.95 and e["etype"] != "Query"),
                       key=lambda e: abs(e["confidence"] - 0.7))
        for e in cands[: args.limit]:
            chain = " > ".join(f"{c['etype']}:{c['value'][:40]}" for c, _ in store.chain(e["id"]))
            print(f"{e['id'][:8]}  {e['confidence']:.2f}  {e['etype']} {e['value'][:80]}\n"
                  f"          why: {explain(e['features']) or '-'}\n          via: {chain}")
        print(f"({len(cands)} unlabelled candidates; label with: label <id> --verdict confirmed|rejected|namesake)")
    elif args.cmd == "label":
        ent = store.resolve_ref(args.ref)
        if ent["is_subject"] and args.verdict != "confirmed":
            raise ValueError("seeds are the principal's by definition; remove a wrong seed by starting a new engagement")
        store.set_label(ent["id"], args.verdict, args.note, args.analyst)
        _rescore(store)
        print(f"Labelled {ent['etype']} {ent['value']} as {args.verdict}; scores updated (next run re-plans).")
    elif args.cmd == "merge":
        src, dst = store.resolve_ref(args.src), store.resolve_ref(args.dst)
        store.merge(src["id"], dst["id"])
        _rescore(store)
        print(f"Merged {src['etype']} {src['value']} into {dst['etype']} {dst['value']}")
    elif args.cmd == "mcp":
        return _mcp(args, store)
    elif args.cmd == "ui":
        from .ui.server import run_ui
        store.close()  # the UI uses its own read-only connections
        run_ui(args.db, args.port, not args.no_browser)
    elif args.cmd == "associates":
        rows = store.associates()
        for a in rows:
            print(f"{a['id'][:8]}  {a['relationship']:<15} {a['name'][:60]}  ({a['selectors']} selectors, "
                  f"set by {a['set_by']})  basis: {(a['basis'] or '-')[:120]}")
            if args.show:
                for e in store.associate_entities(a["id"]):
                    print(f"            {e['id'][:8]}  {e['etype']:<12} {e['value'][:90]}")
        print(f"({len(rows)} associates; recorded only, never investigated)")
    elif args.cmd == "associate":
        ent = store.resolve_ref(args.ref)
        if ent["is_subject"]:
            raise ValueError("a seed is the principal's own selector, not an associate's")
        if not ent["is_third_party"]:
            raise ValueError("entity is attributed to the principal; label it `namesake` first if it is someone "
                             "else's")
        aid = store.ensure_associate(args.name, args.relationship, args.note or "analyst", set_by="analyst")
        n = store.assign_associate(ent["id"], aid)
        print(f"Attributed {n} selector(s) to {args.name} ({args.relationship}).")
    elif args.cmd == "queue":
        for t in store.queued(args.limit):
            print(f"{t['priority']:+.2f}  {t['collector']:<12} {t['etype']} {t['value'][:80]}")
    elif args.cmd == "verify":
        from .exports import verify_evidence
        res = verify_evidence(store, EvidenceStore(evidence_dir_for(args.db)))
        print(json.dumps(res, indent=2))
        return 1 if res["missing"] or res["corrupt"] else 0
    elif args.cmd == "manifest":
        from .exports import manifest
        print(json.dumps(manifest(store, args.out), indent=2))
    elif args.cmd == "export":
        from .exports import export_graph
        print(json.dumps(export_graph(store, args.out), indent=2))
    elif args.cmd == "seal":
        from .seal import seal
        store.close()
        out = seal(args.db, evidence_dir_for(args.db), args.backend)
        print(f"Sealed to {out}; plaintext database and evidence removed.")
    elif args.cmd == "close":
        store.close_engagement()
        print("Engagement closed; collection is now refused.")
    elif args.cmd == "purge":
        if not store.retention_expired() and not args.before_retention:
            raise RuntimeError("Retention date not reached; pass --before-retention to purge anyway.")
        if not args.yes:
            raise RuntimeError("Purge permanently deletes the database and evidence. Re-run with --yes.")
        store.close()
        for path in purge(args.db):
            print(f"deleted {path}")
        print("Files written with --out (reports, manifests, exports) are not tracked; delete them separately.")
    return 0


def _mcp(args, store: Store) -> int:
    from .engine import _lock
    from .mcp_server import HarnessServer, serve
    store.verify_consent()
    from .config import load_user_keys
    load_user_keys()  # keys stay out of the agent's own environment (see scripts/investigate.ps1)
    cfg = EngineConfig(budget_usd=args.budget, max_depth=args.max_depth, agent_floor=args.agent_floor,
                       rounds=1, workers=4)
    loaded, skipped = load_collectors(args.collectors, False)
    engine = Engine(store, EvidenceStore(evidence_dir_for(args.db)), loaded, cfg, skipped)
    with _lock(store.path):  # this session owns the engagement until it exits
        engine.resolver.rescore_all()
        engine.reconcile()
        run_id = store.start_run({**cfg.__dict__, "assess_band": list(cfg.assess_band), "mode": "agent"},
                                 sorted(engine.collectors), skipped)
        try:
            asyncio.run(serve(HarnessServer(engine)))
        finally:
            store.finish_run(run_id, {"tasks": store.task_counts(), "mode": "agent",
                                      "agent_tasks": engine.tasks_run})
    return 0


def _rescore(store: Store) -> None:
    from .resolve import Resolver
    from .config import load_weights
    Resolver(store, load_weights()).rescore_all()


if __name__ == "__main__":
    sys.exit(main())
