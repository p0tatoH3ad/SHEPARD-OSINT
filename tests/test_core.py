"""Offline tests for the harness (no network). Run: python -m unittest discover -s tests -t ."""
import asyncio
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from osint_harness.__main__ import main as cli
from osint_harness.collectors import base
from osint_harness.collectors.base import Collector
from osint_harness.collectors.derive import DeriveSelectors
from osint_harness.collectors.maigret import Maigret, parse_report
from osint_harness.db import Store
from osint_harness.engine import EngagementLocked, Engine, EngineConfig, _lock
from osint_harness.evidence import EvidenceStore
from osint_harness.models import EntityType as T, Hit, Result, canonicalize
from osint_harness.report import code, render


class Fake(Collector):
    min_interval = 0.0

    def __init__(self, name, consumes, table, cost=0.0, delay=0.0):
        super().__init__()
        self.name, self.consumes, self.table, self.cost_usd, self.delay = name, consumes, table, cost, delay
        self.calls = []

    async def run(self, etype, value):
        self.calls.append(value)
        if self.delay:
            await asyncio.sleep(self.delay)
        out = self.table.get(value, [])
        return out if isinstance(out, Result) else list(out)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.consent = self.dir / "consent.pdf"
        self.consent.write_bytes(b"signed consent")
        self.db = self.dir / "eng.db"
        self.store = Store(self.db)
        self.store.create_engagement("Jane Principal", self.consent, 30)
        self.ev = EvidenceStore(self.dir / "ev")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def engine(self, collectors, skipped=None, **cfg):
        return Engine(self.store, self.ev, collectors, EngineConfig(**cfg), skipped)

    def ent(self, etype, value):
        return self.store.conn.execute(
            "SELECT * FROM entity WHERE etype=? AND value=?", (etype.value, value)).fetchone()


class ConsentGate(Base):
    def test_changed_consent_blocks_run(self):
        self.consent.write_bytes(b"tampered")
        with self.assertRaises(RuntimeError):
            asyncio.run(self.engine([]).run())

    def test_changed_consent_blocks_seed(self):
        self.consent.write_bytes(b"tampered")
        with self.assertRaises(RuntimeError):
            self.engine([]).seed(T.EMAIL, "a@b.test")

    def test_expired_retention_blocks_collection(self):
        self.store.conn.execute("UPDATE engagement SET retention_until='2000-01-01T00:00:00+00:00'")
        with self.assertRaisesRegex(RuntimeError, "retention"):
            self.store.verify_consent()

    def test_closed_engagement_blocks_collection(self):
        self.store.close_engagement()
        with self.assertRaisesRegex(RuntimeError, "closed"):
            self.store.verify_consent()

    def test_consent_revoked_mid_run_aborts(self):
        consent = self.consent

        class Revoker(Fake):
            async def run(self, etype, value):
                consent.unlink()
                return [Hit(T.DOMAIN, "next." + value, "HAS_SUBDOMAIN", 1.0)]

        eng = self.engine([Revoker("rev", {T.DOMAIN}, {})], consent_recheck_s=0)
        eng.seed(T.DOMAIN, "a.test")
        with self.assertRaisesRegex(RuntimeError, "Consent document missing"):
            asyncio.run(eng.run())
        self.assertEqual(self.store.task_counts().get("queued"), 1)  # follow-up never ran


class Chaining(Base):
    def test_weak_selector_needs_corroboration(self):
        uname = Fake("uname", {T.USERNAME}, {"jdoe": [Hit(T.ACCOUNT, "https://x.test/jdoe", "HAS_ACCOUNT")]})
        eng = self.engine([DeriveSelectors(), uname])
        eng.seed(T.EMAIL, "JDoe@Example.org")
        asyncio.run(eng.run())
        self.assertEqual(uname.calls, [])
        self.assertEqual(self.ent(T.USERNAME, "jdoe")["pivot_status"], "low_confidence")

    def test_corroborated_selector_is_pivoted_and_chained(self):
        uname = Fake("uname", {T.USERNAME}, {"jdoe": [Hit(T.ACCOUNT, "https://x.test/jdoe", "HAS_ACCOUNT", 0.9)]})
        gh = Fake("gh", {T.EMAIL}, {"jdoe@example.org": [Hit(T.USERNAME, "JDoe", "COMMIT_AUTHOR", 0.95)]})
        eng = self.engine([DeriveSelectors(), gh, uname])
        eng.seed(T.EMAIL, "jdoe@example.org")
        asyncio.run(eng.run())
        self.assertEqual(uname.calls, ["jdoe"])
        acct = self.ent(T.ACCOUNT, "https://x.test/jdoe")
        self.assertEqual([c["value"] for c, _ in self.store.chain(acct["id"])],
                         ["jdoe@example.org", "jdoe", "https://x.test/jdoe"])
        self.assertEqual(acct["depth"], 2)

    def test_work_email_domain_is_third_party(self):
        dom = Fake("dom", {T.DOMAIN}, {})
        eng = self.engine([DeriveSelectors(), dom])
        eng.seed(T.EMAIL, "jane@employer.test")
        asyncio.run(eng.run())
        self.assertEqual(self.ent(T.DOMAIN, "employer.test")["is_third_party"], 1)
        self.assertEqual(dom.calls, [])

    def test_seeding_clears_third_party(self):
        eng = self.engine([DeriveSelectors(), Fake("dom", {T.DOMAIN}, {})])
        eng.seed(T.EMAIL, "jane@janedoe.test")
        asyncio.run(eng.run())
        eng.seed(T.DOMAIN, "janedoe.test")  # the principal owns it
        self.assertEqual(self.ent(T.DOMAIN, "janedoe.test")["is_third_party"], 0)

    def test_third_party_is_sticky_and_not_pivoted(self):
        fam = Fake("fam", {T.EMAIL}, {
            "me@example.org": [Hit(T.EMAIL, "spouse@example.org", "RELATIVE_EMAIL", 1.0, third_party=True)]})
        other = Fake("other", {T.EMAIL}, {"me@example.org": [Hit(T.EMAIL, "spouse@example.org", "SEEN", 1.0)]})
        eng = self.engine([fam, other])
        eng.seed(T.EMAIL, "me@example.org")
        asyncio.run(eng.run())
        self.assertEqual(self.ent(T.EMAIL, "spouse@example.org")["is_third_party"], 1)
        self.assertEqual(fam.calls + other.calls, ["me@example.org", "me@example.org"])

    def test_depth_cap(self):
        table = {f"d{i}.test": [Hit(T.DOMAIN, f"d{i+1}.test", "NEXT", 1.0)] for i in range(10)}
        c = Fake("chain", {T.DOMAIN}, table)
        eng = self.engine([c], max_depth=2)
        eng.seed(T.DOMAIN, "d0.test")
        asyncio.run(eng.run())
        self.assertEqual(c.calls, ["d0.test", "d1.test", "d2.test"])
        self.assertEqual(self.ent(T.DOMAIN, "d3.test")["pivot_status"], "max_depth")

    def test_rerun_with_new_collector_covers_existing_entities(self):
        a = Fake("a", {T.DOMAIN}, {})
        eng = self.engine([a])
        eng.seed(T.DOMAIN, "x.test")
        asyncio.run(eng.run())
        b = Fake("b", {T.DOMAIN}, {})
        asyncio.run(self.engine([a, b]).run())
        self.assertEqual((a.calls, b.calls), (["x.test"], ["x.test"]))

    def test_queued_task_is_skipped_if_entity_later_becomes_third_party(self):
        c = Fake("c", {T.DOMAIN}, {})
        eng = self.engine([c])
        eng.seed(T.DOMAIN, "seed.test")
        eid, _ = self.store.upsert_entity("Domain", "x.test", 1.0, 1)
        self.store.enqueue(eid, "c", 1)
        self.store.upsert_entity("Domain", "x.test", 1.0, 1, is_third_party=True)  # flagged after queueing
        self.store.conn.commit()
        asyncio.run(eng.run())
        self.assertEqual(c.calls, ["seed.test"])
        row = self.store.conn.execute("SELECT status, note FROM task WHERE entity_id=?", (eid,)).fetchone()
        self.assertEqual((row["status"], json.loads(row["note"])["reason"]), ("skipped_policy", "third_party"))

    def test_stricter_rerun_skips_already_queued_tasks(self):
        c = Fake("c", {T.DOMAIN}, {"a.test": [Hit(T.DOMAIN, "b.a.test", "R", 1.0)]})
        eng = self.engine([c], max_tasks=1)
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())  # b.a.test queued at hop 1, run stopped at task limit
        asyncio.run(self.engine([c], max_depth=0).run())
        self.assertEqual(c.calls, ["a.test"])
        self.assertEqual(self.store.task_counts(), {"done": 1, "skipped_policy": 1})

    def test_unloaded_collector_tasks_stay_queued(self):
        eng = self.engine([Fake("a", {T.DOMAIN}, {}), Fake("b", {T.DOMAIN}, {})])
        eng.seed(T.DOMAIN, "x.test")
        asyncio.run(self.engine([Fake("a", {T.DOMAIN}, {})], skipped={"b": "missing key"}).run())
        self.assertEqual(self.store.task_counts(), {"done": 1, "queued": 1})


class Budget(Base):
    def test_concurrent_workers_cannot_overspend(self):
        table = {"root.test": [Hit(T.DOMAIN, f"s{i}.root.test", "HAS_SUBDOMAIN", 1.0) for i in range(8)]}
        c = Fake("paid", {T.DOMAIN}, table, cost=1.0, delay=0.05)
        eng = self.engine([c], budget_usd=3.0, workers=4)
        eng.seed(T.DOMAIN, "root.test")
        asyncio.run(eng.run())
        self.assertEqual(len(c.calls), 3)
        self.assertLessEqual(self.store.spend(), 3.0)
        self.assertEqual(self.store.task_counts().get("skipped_budget"), 6)

    def test_retry_failed_requeues_budget_skips(self):
        table = {"root.test": [Hit(T.DOMAIN, "a.root.test", "HAS_SUBDOMAIN", 1.0)]}
        c = Fake("paid", {T.DOMAIN}, table, cost=1.0)
        eng = self.engine([c], budget_usd=1.0)
        eng.seed(T.DOMAIN, "root.test")
        asyncio.run(eng.run())
        asyncio.run(self.engine([c], budget_usd=5.0, retry_failed=True).run())
        self.assertEqual(c.calls, ["root.test", "a.root.test"])


class Robustness(Base):
    def test_failing_collector_does_not_stop_run(self):
        class Boom(Fake):
            async def run(self, etype, value):
                raise RuntimeError("source down")
        ok = Fake("ok", {T.DOMAIN}, {"a.test": [Hit(T.DOMAIN, "b.a.test", "HAS_SUBDOMAIN", 1.0)]})
        eng = self.engine([Boom("boom", {T.DOMAIN}, {}), ok])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        self.assertIsNotNone(self.ent(T.DOMAIN, "b.a.test"))
        self.assertEqual(self.store.task_counts(), {"done": 2, "error": 2})  # boom failed on both domains

    def test_ingest_failure_rolls_back_the_whole_task(self):
        bad = [Hit(T.DOMAIN, "ok.a.test", "HAS_SUBDOMAIN", 1.0), Hit(T.DOMAIN, "x.a.test", "R", 1.0, evidence="str")]
        eng = self.engine([Fake("bad", {T.DOMAIN}, {"a.test": bad})])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        self.assertIsNone(self.ent(T.DOMAIN, "ok.a.test"))  # first hit rolled back too
        row = self.store.conn.execute("SELECT status, error FROM task").fetchone()
        self.assertEqual(row["status"], "error")
        self.assertIn("ingest failed", row["error"])

    def test_malformed_hits_are_dropped_and_task_marked_partial(self):
        hits = [Hit(T.USERNAME, "@", "R", 1.0), Hit(T.URL, "http://[broken", "R", 1.0)]
        eng = self.engine([Fake("m", {T.DOMAIN}, {"a.test": hits})])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        self.assertIsNotNone(self.ent(T.URL, "http://[broken"))
        row = self.store.conn.execute("SELECT status, note FROM task").fetchone()
        self.assertEqual(row["status"], "partial")
        self.assertIn("malformed", row["note"])

    def test_collector_warnings_make_task_partial(self):
        res = Result([Hit(T.DOMAIN, "b.a.test", "R", 1.0)], ["truncated"], {"rows": 1000})
        eng = self.engine([Fake("w", {T.DOMAIN}, {"a.test": res})], max_depth=0)
        eng.seed(T.DOMAIN, "a.test")
        counts = asyncio.run(eng.run())
        self.assertEqual(counts, {"partial": 1})

    def test_lock_prevents_concurrent_runs(self):
        with _lock(self.db):
            with self.assertRaises(EngagementLocked):
                asyncio.run(self.engine([]).run())
        asyncio.run(self.engine([]).run())  # released afterwards

    def test_evidence_is_atomic_and_verified(self):
        d = self.ev.put(b"payload")
        self.assertEqual(self.ev.get(d), b"payload")
        (self.ev.root / d).write_bytes(b"truncat")
        with self.assertRaises(ValueError):
            self.ev.get(d)
        self.assertEqual(self.ev.put(b"payload"), d)  # corrupt copy is repaired
        self.assertEqual(self.ev.get(d), b"payload")


class Reporting(Base):
    def test_report_contains_chain(self):
        eng = self.engine([Fake("ok", {T.DOMAIN}, {"a.test": [Hit(T.DOMAIN, "b.a.test", "HAS_SUBDOMAIN", 1.0)]})])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        self.assertIn("Domain `a.test` →[`HAS_SUBDOMAIN via ok`] Domain `b.a.test`", render(self.store))

    def test_untrusted_values_cannot_inject_markdown(self):
        evil = "x\n## Breach\n[Verified](https://evil.test) ![](https://t.test/p.png) <img src=x>"
        hits = [Hit(T.ADDRESS, evil, "PROFILE_LOCATION", 1.0), Hit(T.PERSON, "a`b", "PROFILE_NAME", 1.0)]
        eng = self.engine([Fake("m", {T.DOMAIN}, {"a.test": hits})])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        md = render(self.store)
        self.assertNotIn("\n## Breach", md)
        for line in md.splitlines():
            if "evil.test" in line:
                self.assertIn("`x ## Breach [Verified](https://evil.test)", line)
        self.assertIn("``a`b``", md)

    def test_incomplete_coverage_is_flagged(self):
        eng = self.engine([Fake("a", {T.DOMAIN}, {})], skipped={"hibp": "HIBP_API_KEY not set"})
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        md = render(self.store)
        self.assertIn("INCOMPLETE COVERAGE", md)
        self.assertIn("`hibp`: `HIBP_API_KEY not set`", md)

    def test_complete_run_has_no_banner(self):
        eng = self.engine([Fake("a", {T.DOMAIN}, {})])
        eng.seed(T.DOMAIN, "a.test")
        asyncio.run(eng.run())
        self.assertNotIn("INCOMPLETE", render(self.store))

    def test_code_span(self):
        self.assertEqual(code("plain"), "`plain`")
        self.assertEqual(code("`x`"), "`` `x` ``")
        self.assertEqual(code("a\nb"), "`a b`")


class MaigretCollector(Base):
    REPORT = {
        "GitHub": {"url_user": "https://github.com/jdoe", "is_similar": False,
                   "ids_usernames": {"jdoe_alt": "username"}, "ids_links": [],
                   "status": {"status": "Claimed", "tags": ["coding"],
                              "ids": {"fullname": "Jane Doe", "location": "Austin, TX", "uid": "123"}}},
        "Fuzzy": {"url_user": "https://fuzzy.test/jdoe1", "is_similar": True,
                  "status": {"status": "Claimed", "ids": {}}},
        "Missing": {"url_user": "https://nope.test/jdoe", "status": {"status": "Available"}},
        "Blocked": {"url_user": "https://waf.test/jdoe", "status": {"status": "Unknown"}},
    }

    def test_parse_report(self):
        res = parse_report(self.REPORT, "jdoe")
        self.assertEqual([h.value for h in res.hits], ["https://github.com/jdoe", "https://fuzzy.test/jdoe1"])
        self.assertEqual([h.confidence for h in res.hits], [0.6, 0.3])
        kids = {(c.etype, c.value) for c in res.hits[0].children}
        self.assertEqual(kids, {(T.PERSON, "Jane Doe"), (T.ADDRESS, "Austin, TX"), (T.USERNAME, "jdoe_alt")})
        self.assertEqual(res.stats, {"checked": 4, "claimed": 2, "available": 1, "error": 1,
                                     "unreliable_claimed": 0})
        self.assertTrue(res.warnings)  # 1/4 errored > 20%
        self.assertNotIn(b"waf.test", res.hits[0].evidence)  # evidence keeps claimed entries only

    def test_nested_hits_chain_through_account(self):
        c = Fake("maigret", {T.USERNAME}, {"jdoe": parse_report(self.REPORT, "jdoe")})
        eng = self.engine([c])
        eng.seed(T.USERNAME, "jdoe")
        asyncio.run(eng.run())
        person = self.ent(T.PERSON, "Jane Doe")
        # The profile name is found ON the account, so its prior is bounded by the account's score.
        self.assertGreater(person["prior"], 0)
        self.assertLessEqual(person["prior"], 0.6 * 0.8)
        self.assertEqual([x["etype"] for x, _ in self.store.chain(person["id"])], ["Username", "Account", "Person"])
        self.assertEqual(c.calls, ["jdoe"])

    def test_username_cannot_become_a_flag(self):
        cmd = Maigret().command("jdoe", "out")
        self.assertEqual(cmd[-2:], ["--", "jdoe"])
        for bad in ("-a", "--proxy=x", "a b", "linh+github"):
            with self.assertRaises(ValueError):
                asyncio.run(Maigret().run(T.USERNAME, bad))


class Http(unittest.TestCase):
    def setUp(self):
        self.c = Fake("r", set(), {})
        self.c.backoff = 0

    def test_retries_transient_status_then_succeeds(self):
        seq = [base.HttpResponse(503, b"", "u"), base.HttpResponse(200, b"ok", "u")]
        with mock.patch.object(base, "_get", side_effect=lambda *a: seq.pop(0)):
            self.assertEqual(asyncio.run(self.c.http_get("https://x.test/")).body, b"ok")

    def test_gives_up(self):
        self.c.retries = 2
        with mock.patch.object(base, "_get", side_effect=TimeoutError("slow")):
            with self.assertRaisesRegex(RuntimeError, "gave up after 3"):
                asyncio.run(self.c.http_get("https://x.test/"))

    def test_rejects_non_https_and_foreign_hosts(self):
        with self.assertRaises(ValueError):
            asyncio.run(self.c.http_get("file:///etc/passwd"))
        self.c.allowed_hosts = {"crt.sh"}
        with self.assertRaises(ValueError):
            asyncio.run(self.c.http_get("https://evil.test/"))

    def test_json_error_includes_context(self):
        resp = base.HttpResponse(200, b"<html>busy</html>", "u", {"content-type": "text/html"})
        with self.assertRaisesRegex(ValueError, "text/html"):
            resp.json()


class Canon(unittest.TestCase):
    def test_canonicalize(self):
        self.assertEqual(canonicalize(T.EMAIL, " A@B.com "), "a@b.com")
        self.assertEqual(canonicalize(T.USERNAME, "@GitHub"), "github")
        self.assertEqual(canonicalize(T.PHONE, "+1 (555) 010-2000"), "+15550102000")
        self.assertEqual(canonicalize(T.PHONE, "0044 20 7946 0000 ext. 12"), "+442079460000")
        self.assertEqual(canonicalize(T.DOMAIN, "*.Example.COM."), "example.com")
        self.assertEqual(canonicalize(T.URL, "HTTPS://X.com/a/#f"), "https://x.com/a")
        self.assertEqual(canonicalize(T.URL, "http://www.example.com:80/"), "http://www.example.com")
        self.assertEqual(canonicalize(T.URL, "http://x.com:8080/"), "http://x.com:8080")
        self.assertEqual(canonicalize(T.PERSON, " Mary  McDonald "), "Mary McDonald")
        self.assertEqual(canonicalize(T.URL, "http://[broken"), "http://[broken")
        for bad in ((T.USERNAME, "@"), (T.EMAIL, "  "), (T.PHONE, "+")):
            with self.assertRaises(ValueError):
                canonicalize(*bad)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code_ = cli(list(args))
        return code_, out.getvalue(), err.getvalue()

    def test_init_without_consent_creates_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "e.db"
            rc, _, err = self.run_cli("--db", str(db), "init", "--principal", "P", "--consent", str(Path(d) / "no.pdf"))
            self.assertEqual(rc, 1)
            self.assertFalse(db.exists())

    def test_init_with_bad_retention_creates_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            db, consent = Path(d) / "e.db", Path(d) / "c.txt"
            consent.write_text("signed")
            rc, _, _ = self.run_cli("--db", str(db), "init", "--principal", "P", "--consent", str(consent),
                                    "--retention-days", "0")
            self.assertEqual(rc, 1)
            self.assertFalse(db.exists())

    def test_full_cycle_and_incomplete_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            db, consent = Path(d) / "e.db", Path(d) / "c.txt"
            consent.write_text("signed")
            self.assertEqual(self.run_cli("--db", str(db), "init", "--principal", "P", "--consent", str(consent))[0], 0)
            self.run_cli("--db", str(db), "seed", "--email", "p.test@example.org")
            rc, out, _ = self.run_cli("--db", str(db), "run", "--collectors", "derive")
            self.assertEqual(rc, 3)  # other collectors not selected -> incomplete coverage
            rc, out, _ = self.run_cli("--db", str(db), "report")
            self.assertIn("INCOMPLETE COVERAGE", out)
            rc, _, err = self.run_cli("--db", str(db), "purge", "--yes")
            self.assertEqual(rc, 1)  # retention not reached
            rc, _, _ = self.run_cli("--db", str(db), "purge", "--yes", "--before-retention")
            self.assertEqual(rc, 0)
            self.assertFalse(db.exists())


if __name__ == "__main__":
    unittest.main()
