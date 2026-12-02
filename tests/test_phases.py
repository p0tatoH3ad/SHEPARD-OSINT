"""Tests for identity resolution, evaluation loops, new collectors, LLM passes and phase-5 features.
All offline: network, subprocesses and the LLM are faked."""
import asyncio
import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from osint_harness import assess, config, evaluate, exports, seal
from osint_harness.__main__ import main as cli
from osint_harness.collectors import base
from osint_harness.collectors.base import Collector, CollectorContext, HttpResponse
from osint_harness.collectors.bbot import parse_events
from osint_harness.collectors.holehe import Holehe, parse_output
from osint_harness.collectors.image import exif_hits
from osint_harness.collectors.llm_extract import ground
from osint_harness.collectors.maigret import parse_report
from osint_harness.collectors.page import PageFetch, mentions_principal
from osint_harness.collectors.pdl import PeopleDataLabs, parse_person
from osint_harness.collectors.search import BraveSearch
from osint_harness.collectors.twilio import parse_lookup
from osint_harness.collectors.wayback import Wayback, split_resume
from osint_harness.db import Store
from osint_harness.engine import Engine, EngineConfig
from osint_harness.evidence import EvidenceStore
from osint_harness.llm import LLM, LLMError
from osint_harness.models import EntityType as T, Hit, Result
from osint_harness.report import render
from osint_harness.resolve import Resolver, name_evidence, username_rarity
from osint_harness.risk import assess_risks
from osint_harness.textutil import find_emails, find_phones, html_to_text, profile_url

from .test_core import Base, Fake


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------- phase 1
class Resolution(Base):
    def test_backlink_to_seed_makes_an_account_attributable(self):
        # The profile page links back to the seeded email: strong, specific evidence.
        acct = Hit(T.ACCOUNT, "https://site.test/jp", "HAS_ACCOUNT", 0.6,
                   children=[Hit(T.EMAIL, "jane@example.org", "PROFILE_EMAIL", 0.9)])
        other = Hit(T.ACCOUNT, "https://other.test/jp", "HAS_ACCOUNT", 0.6)
        eng = self.engine([Fake("m", {T.USERNAME}, {"janeprincipal": [acct, other]})])
        eng.seed(T.EMAIL, "jane@example.org")
        eng.seed(T.USERNAME, "janeprincipal")
        run(eng.run())
        linked, plain = self.ent(T.ACCOUNT, "https://site.test/jp"), self.ent(T.ACCOUNT, "https://other.test/jp")
        self.assertGreater(linked["confidence"], 0.9)
        self.assertLess(plain["confidence"], linked["confidence"])
        self.assertIn("backlink_to_subject", json.loads(linked["features"])["contrib"])

    def test_name_mismatch_lowers_score(self):
        match = Hit(T.ACCOUNT, "https://a.test/x", "HAS_ACCOUNT", 0.6,
                    children=[Hit(T.PERSON, "Jane Principal", "PROFILE_NAME", 0.8)])
        miss = Hit(T.ACCOUNT, "https://b.test/x", "HAS_ACCOUNT", 0.6,
                   children=[Hit(T.PERSON, "Robert Smithers", "PROFILE_NAME", 0.8)])
        eng = self.engine([Fake("m", {T.USERNAME}, {"handle123x": [match, miss]})])
        eng.seed(T.USERNAME, "handle123x")
        run(eng.run())
        self.assertGreater(self.ent(T.ACCOUNT, "https://a.test/x")["confidence"],
                           self.ent(T.ACCOUNT, "https://b.test/x")["confidence"] + 0.3)

    def test_name_and_rarity_helpers(self):
        self.assertEqual(name_evidence("Jane Principal", ["jane principal"]), (1.0, 0.0))
        self.assertEqual(name_evidence("Jane Principal", ["Bob Principal"]), (0.5, 0.0))
        self.assertEqual(name_evidence("Jane Principal", ["Bob Smith"]), (0.0, 1.0))
        self.assertEqual(name_evidence("Jane Principal", ["github"]), (0.0, 0.0))
        self.assertLess(username_rarity("john"), username_rarity("jprincipal1987"))

    def test_confirmed_label_overrides_and_enables_pivot(self):
        email = Hit(T.EMAIL, "jp@corp.test", "FOUND", 0.3, third_party=True)
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [email]}), Fake("b", {T.EMAIL}, {})])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        e = self.ent(T.EMAIL, "jp@corp.test")
        self.assertEqual(e["pivot_status"], "third_party")
        self.store.set_label(e["id"], "confirmed")
        run(eng.run())
        e = self.ent(T.EMAIL, "jp@corp.test")
        self.assertEqual(e["confidence"], 0.99)
        self.assertEqual(e["is_third_party"], 0)
        self.assertEqual(self.store.conn.execute(
            "SELECT status FROM task WHERE entity_id=? AND collector='b'", (e["id"],)).fetchone()[0], "done")

    def test_namesake_label_blocks_pivot_even_when_confident(self):
        acct = Hit(T.EMAIL, "other@x.test", "FOUND", 1.0)
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [acct]}), Fake("b", {T.EMAIL}, {})])
        eng.seed(T.USERNAME, "jdoe")
        self.store.conn.commit()
        run(eng.run())
        e = self.ent(T.EMAIL, "other@x.test")
        self.store.set_label(e["id"], "namesake")
        run(eng.run())
        e = self.ent(T.EMAIL, "other@x.test")
        self.assertEqual(e["confidence"], 0.01)
        self.assertEqual(e["pivot_status"], "analyst_namesake")

    def test_queued_task_rechecked_after_label(self):
        email = Hit(T.EMAIL, "lead@x.test", "FOUND", 1.0)
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [email]})])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        b = Fake("b", {T.EMAIL}, {})
        eng2 = self.engine([b])
        eng2.reconcile()
        self.store.set_label(self.ent(T.EMAIL, "lead@x.test")["id"], "rejected")
        run(eng2.run())
        self.assertNotIn("lead@x.test", b.calls)

    def test_best_first_ordering(self):
        hits = [Hit(T.EMAIL, "low@x.test", "F", 0.75), Hit(T.EMAIL, "high@x.test", "F", 1.0)]
        b = Fake("b", {T.EMAIL}, {})
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": hits}), b], workers=1)
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        self.assertEqual(b.calls, ["high@x.test", "low@x.test"])

    def test_collector_policy_knobs(self):
        class Cheap(Fake):
            min_confidence = 0.4
            requires_corroboration = False
        url = Hit(T.URL, "https://example.test/p", "F", 0.5)
        cheap, strict = Cheap("cheap", {T.URL}, {}), Fake("strict", {T.URL}, {})
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [url]}), cheap, strict])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        self.assertEqual(cheap.calls, ["https://example.test/p"])
        self.assertEqual(strict.calls, [])

    def test_strong_threshold_waives_corroboration(self):
        u = Hit(T.USERNAME, "alt_handle_77", "F", 0.95)
        nxt = Fake("b", {T.USERNAME}, {})
        eng = self.engine([Fake("a", {T.EMAIL}, {"j@x.test": [u]}), nxt], strong_threshold=0.9)
        eng.seed(T.EMAIL, "j@x.test")
        run(eng.run())
        self.assertIn("alt_handle_77", nxt.calls)

    def test_merge_moves_provenance(self):
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [Hit(T.PERSON, "J. Doe", "N", 0.8),
                                                             Hit(T.PERSON, "Jane Doe", "N", 0.8)]})])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        a, b = self.ent(T.PERSON, "J. Doe"), self.ent(T.PERSON, "Jane Doe")
        self.store.merge(a["id"], b["id"])
        self.assertEqual(self.store.resolve_ref(a["id"])["id"], b["id"])
        self.assertEqual(self.store.corroboration(b["id"]), 1)
        self.assertNotIn(a["id"], {e["id"] for e in self.store.entities()})
        with self.assertRaises(ValueError):
            self.store.merge(a["id"], b["id"])

    def test_resolve_ref_forms(self):
        eid = self.engine([]).seed(T.EMAIL, "ref@x.test")
        self.assertEqual(self.store.resolve_ref(eid[:8])["id"], eid)
        self.assertEqual(self.store.resolve_ref("Email:ref@x.test")["id"], eid)
        with self.assertRaises(ValueError):
            self.store.resolve_ref("Email:none@x.test")

    def test_shared_avatar_links_accounts(self):
        a1 = Hit(T.ACCOUNT, "https://a.test/u", "HAS_ACCOUNT", 0.6,
                 children=[Hit(T.IMAGE, "https://img.test/1.png", "PROFILE_IMAGE", 0.9)])
        a2 = Hit(T.ACCOUNT, "https://b.test/u", "HAS_ACCOUNT", 0.6,
                 children=[Hit(T.IMAGE, "https://img.test/2.png", "PROFILE_IMAGE", 0.9)])
        img = Fake("image", {T.IMAGE}, {
            "https://img.test/1.png": [Hit(T.IMAGE, "sha256:abc", "IMAGE_CONTENT", 1.0)],
            "https://img.test/2.png": [Hit(T.IMAGE, "sha256:abc", "IMAGE_CONTENT", 1.0)]})
        img.min_confidence, img.requires_corroboration = 0.3, False
        eng = self.engine([Fake("m", {T.USERNAME}, {"uniquehandle42": [a1, a2]}), img])
        eng.seed(T.USERNAME, "uniquehandle42")
        self.store.set_label(eng.seed(T.EMAIL, "x@y.test"), "confirmed")  # no-op anchor
        run(eng.run())
        first = self.ent(T.ACCOUNT, "https://a.test/u")
        self.store.set_label(first["id"], "confirmed")
        Resolver(self.store, config.load_weights()).rescore_all()
        second = self.ent(T.ACCOUNT, "https://b.test/u")
        self.assertEqual(json.loads(second["features"])["x"]["same_image"], 1.0)


# ---------------------------------------------------------------- phase 2
class Tuning(Base):
    def _labelled_db(self, path, n=30):
        store = Store(path)
        store.create_engagement("Jane Principal", self.consent, 30)
        for i in range(n):
            eid, _ = store.upsert_entity("Account", f"https://s{i}.test/x", 0.5, 1)
            good = i % 2 == 0
            store.set_score(eid, 0.5, {"x": {"prior_logit": 0.0, "name_match": 1.0 if good else 0.0,
                                              "name_mismatch": 0.0 if good else 1.0}})
            store.set_label(eid, "confirmed" if good else "namesake")
        store.close()

    def test_tune_accepts_better_weights_and_writes_only_weights(self):
        db = self.dir / "train.db"
        self._labelled_db(db)
        with mock.patch.dict(os.environ, {"OSINT_HARNESS_HOME": str(self.dir / "home")}):
            rep = evaluate.tune([db], min_labels=20)
            self.assertTrue(rep["accepted"], rep)
            saved = json.loads((self.dir / "home" / "weights.json").read_text())
            self.assertGreater(saved["weights"]["name_match"], config.DEFAULT_WEIGHTS["name_match"])
            self.assertNotIn("s0.test", (self.dir / "home" / "weights.json").read_text())
            self.assertNotIn("s0.test", (self.dir / "home" / "history.jsonl").read_text())
            self.assertGreater(config.load_weights()["name_match"], config.DEFAULT_WEIGHTS["name_match"])

    def test_tune_refuses_too_few_labels(self):
        db = self.dir / "small.db"
        self._labelled_db(db, n=4)
        with mock.patch.dict(os.environ, {"OSINT_HARNESS_HOME": str(self.dir / "home2")}):
            rep = evaluate.tune([db], min_labels=20)
            self.assertFalse(rep["accepted"])
            self.assertFalse((self.dir / "home2" / "weights.json").exists())

    def test_metrics(self):
        w = {"bias": 0.0, "name_match": 3.0}
        rows = [({"name_match": 1.0}, 1), ({"name_match": 0.0}, 0), ({"name_match": 1.0}, 0)]
        m = evaluate.metrics(rows, w, threshold=0.7)
        self.assertEqual(m["n"], 3)
        self.assertEqual(m["false_attribution_rate"], 0.5)
        self.assertEqual(m["recall"], 1.0)

    def test_bench_scores_canary_and_labels_kept_db(self):
        persona = self.dir / "canary.json"
        persona.write_text(json.dumps({
            "name": "Canary Person", "consent": "consent.pdf", "seeds": {"username": ["canary_handle_9"]},
            "expected": [{"type": "Account", "value": "https://good.test/canary_handle_9"}],
            "negatives": [{"type": "Account", "value": "https://bad.test/canary_handle_9"}]}))
        hits = [Hit(T.ACCOUNT, "https://good.test/canary_handle_9", "HAS_ACCOUNT", 0.6,
                    children=[Hit(T.PERSON, "Canary Person", "PROFILE_NAME", 0.8)]),
                Hit(T.ACCOUNT, "https://bad.test/canary_handle_9", "HAS_ACCOUNT", 0.6,
                    children=[Hit(T.PERSON, "Someone Else", "PROFILE_NAME", 0.8)])]
        keep = self.dir / "bench_keep.db"
        with mock.patch.dict(os.environ, {"OSINT_HARNESS_HOME": str(self.dir / "home3")}):
            res = run(evaluate.bench(persona, [Fake("m", {T.USERNAME}, {"canary_handle_9": hits})],
                                     EngineConfig(), keep_db=keep))
        self.assertEqual(res["found_any"], 1)
        self.assertEqual(res["recall_at_threshold"], 1.0)
        self.assertEqual(res["namesakes_reported"], 0)
        self.assertEqual(len(evaluate.dataset([keep])), 2)

    def test_health_flags_sites_claiming_random_usernames(self):
        class FakeMaigret:
            async def fetch_report(self, username):
                return ({"Liar": {"status": {"status": "Claimed"}, "url_user": f"https://liar.test/{username}"},
                         "Honest": {"status": {"status": "Available"}}}, 0, "")
        with mock.patch.dict(os.environ, {"OSINT_HARNESS_HOME": str(self.dir / "home4")}):
            out = run(evaluate.health(FakeMaigret(), samples=2))
            self.assertEqual(out["claimed_random_username"], ["Liar"])
            self.assertEqual(config.unreliable_sites(), {"Liar"})
            res = parse_report({"Liar": {"status": {"status": "Claimed"}, "url_user": "https://liar.test/x"}},
                               "x", config.unreliable_sites())
            self.assertTrue(res.hits[0].raw["site_unreliable"])


# ---------------------------------------------------------------- phase 3
HTML = """<html><head><title>Jane Principal - Speaker</title><script>var e="hidden@evil.test"</script></head>
<body><p>Contact jane.p@example.org or call +1 (512) 555-0100.</p>
<a href="https://github.com/janep">GitHub</a> <a href="https://twitter.com/intent/tweet">share</a>
<a href="mailto:press@example.org">press</a><img src="/me.jpg"></body></html>"""


class TextAndCollectors(unittest.TestCase):
    def test_html_extraction(self):
        page = html_to_text(HTML, "https://example.org/about")
        self.assertNotIn("hidden@evil.test", page["text"])
        self.assertEqual(page["title"], "Jane Principal - Speaker")
        self.assertIn("https://example.org/me.jpg", page["images"])
        self.assertEqual(find_emails(page["text"], page["links"]), ["jane.p@example.org", "press@example.org"])
        self.assertEqual(find_phones(page["text"], page["links"]), ["+1 (512) 555-0100"])
        self.assertTrue(profile_url("https://github.com/janep"))
        self.assertFalse(profile_url("https://twitter.com/intent/tweet"))
        self.assertFalse(profile_url("https://github.com/login"))
        self.assertEqual(mentions_principal(page["text"] + page["title"], "Jane Principal"), "full")

    def test_page_collector(self):
        pc = PageFetch()
        pc.bind(CollectorContext(None, None, "Jane Principal"))

        async def fake_fetch(url, accept, max_bytes, **kw):
            return HttpResponse(200, HTML.encode(), url, {"content-type": "text/html; charset=utf-8"})
        with mock.patch.object(pc, "fetch_public", fake_fetch):
            res = run(pc.run(T.URL, "https://example.org/about"))
        kinds = {(h.etype, h.value) for h in res.hits}
        self.assertIn((T.EMAIL, "jane.p@example.org"), kinds)
        self.assertIn((T.ACCOUNT, "https://github.com/janep"), kinds)
        self.assertEqual(res.hits[0].confidence, 0.6)
        self.assertEqual(res.captures, [HTML.encode()])  # page kept as evidence even without hits
        self.assertIn("https://example.org/about", pc.ctx.pages)  # cached for the LLM extractor

    def test_fetch_public_refuses_private_hosts_and_bad_schemes(self):
        c = PageFetch()
        local = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]
        with mock.patch("socket.getaddrinfo", return_value=local):
            with self.assertRaisesRegex(ValueError, "non-public"):
                run(c.fetch_public("http://intranet.test/", ("text/html",), 1000))
        with self.assertRaises(ValueError):
            run(c.fetch_public("file:///etc/passwd", ("text/html",), 1000))

    def test_fetch_public_rechecks_redirect_targets(self):
        c = PageFetch()
        c.min_interval = 0

        def addr(host, *a, **k):
            ip = "93.184.216.34" if host == "public.test" else "10.0.0.5"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80))]
        redirect = HttpResponse(302, b"", "", {"location": "http://internal.test/admin"})
        with mock.patch("socket.getaddrinfo", side_effect=addr), mock.patch.object(base, "_get_pinned", return_value=redirect):
            with self.assertRaisesRegex(ValueError, "non-public"):
                run(c.fetch_public("http://public.test/", ("text/html",), 1000))

    def test_search(self):
        s = BraveSearch()
        body = json.dumps({"web": {"results": [
            {"url": "https://a.test/1", "title": "Jane", "description": "contact jane@x.test today"},
            {"url": "https://b.test/2", "title": "Other", "description": "nothing"}]}}).encode()
        with mock.patch.dict(os.environ, {"BRAVE_API_KEY": "k"}), \
                mock.patch.object(s, "http_get", mock.AsyncMock(return_value=HttpResponse(200, body, "u"))):
            res = run(s.run(T.EMAIL, "jane@x.test"))
        self.assertEqual([h.confidence for h in res.hits], [0.6, 0.45])
        self.assertEqual(res.stats["query"], '"jane@x.test"')
        self.assertFalse(BraveSearch().available()[0])

    def test_pdl_parse_and_gated_fields(self):
        body = {"status": 200, "likelihood": 8, "data": {
            "full_name": "Jane Principal", "personal_emails": ["jp@gmail.test"], "phone_numbers": ["+15125550100"],
            "location_street_address": "12 Oak Street", "location_locality": "Austin", "location_region": "TX",
            "mobile_phone": True, "profiles": [{"network": "github", "url": "github.com/janep"}],
            "job_company_name": "Acme"}}
        res = parse_person(body, body["data"], "src")
        vals = {(h.etype, h.value) for h in res.hits}
        self.assertIn((T.ADDRESS, "12 Oak Street, Austin, TX"), vals)
        self.assertIn((T.ACCOUNT, "https://github.com/janep"), vals)
        self.assertTrue(all(h.confidence <= 0.8 for h in res.hits))
        self.assertIn("mobile_phone", res.warnings[0])
        p = PeopleDataLabs()
        with mock.patch.dict(os.environ, {"PDL_API_KEY": "k"}), \
                mock.patch.object(p, "http_get", mock.AsyncMock(return_value=HttpResponse(404, b"{}", "u"))):
            r = run(p.run(T.EMAIL, "nobody@x.test"))
        self.assertEqual((r.hits, r.stats["cost_usd"]), ([], 0.0))

    def test_twilio_holehe_bbot_exif(self):
        r = parse_lookup({"valid": True, "country_code": "US", "line_type_intelligence":
                          {"type": "mobile", "carrier_name": "Carrier X"},
                          "caller_name": {"caller_name": "JANE PRINCIPAL"}}, "src")
        self.assertEqual(r.stats["line_type"], "mobile")
        self.assertEqual({h.etype for h in r.hits}, {T.ORG, T.PERSON})
        h = parse_output("\x1b[32m[+] twitter.com\x1b[0m\n[x] instagram.com\n[+] spotify.com\n", "j@x.test")
        self.assertEqual(len(h.hits), 2)
        self.assertTrue(h.warnings)
        self.assertEqual(Holehe().command("j@x.test")[-2:], ["--", "j@x.test"])
        b = parse_events([json.dumps({"type": "DNS_NAME", "data": "dev.example.org"}),
                          json.dumps({"type": "DNS_NAME", "data": "evil.test"}),
                          json.dumps({"type": "EMAIL_ADDRESS", "data": "bob@example.org"}), "not json"],
                         "example.org")
        self.assertEqual([(x.etype, x.third_party) for x in b.hits], [(T.DOMAIN, False), (T.EMAIL, True)])
        self.assertTrue(b.warnings)
        ex = exif_hits({"GPSLatitude": 30.26715, "GPSLongitude": -97.74306, "SerialNumber": "123",
                        "Make": "Canon"}, "src")
        self.assertEqual(ex[0].value, "GPS 30.26715,-97.74306")

    def test_wayback_pages_with_resume_key(self):
        self.assertEqual(split_resume([["h"], ["a", "1"], [], ["KEY"]]), ([["h"], ["a", "1"]], "KEY"))
        w = Wayback()
        w.max_pages = 2
        pages = [json.dumps([["original", "timestamp"], ["http://x.test/a", "2001"], [], ["K1"]]).encode(),
                 json.dumps([["original", "timestamp"], ["http://x.test/b", "2002"], [], ["K2"]]).encode()]
        resp = [HttpResponse(200, p, "u") for p in pages]
        with mock.patch.object(w, "http_get", mock.AsyncMock(side_effect=resp)):
            r = run(w.run(T.DOMAIN, "x.test"))
        self.assertEqual(len(r.hits), 2)
        self.assertTrue(r.warnings)  # still more after max_pages


# ---------------------------------------------------------------- phase 4
class FakeLLM:
    """Stands in for llm.LLM: returns canned JSON per role."""

    def __init__(self, responses):
        self.responses, self.calls = responses, []

    def structured(self, role, system, user, schema, max_tokens=16000):
        self.calls.append((role, user))
        r = self.responses.get(role)
        data = r(user) if callable(r) else r
        if isinstance(data, Exception):
            raise data
        return json.loads(json.dumps(data)), 0.01, "fake-model"


class LLMLayer(Base):
    def test_grounding_drops_invented_findings(self):
        text = "Jane Principal works at Acme Corp. Reach her at jane@acme.test."
        data = {"page_about_principal": "yes", "findings": [
            {"type": "Organization", "value": "Acme Corp", "quote": "works at Acme Corp", "about_principal": "yes",
             "relation": "employer"},
            {"type": "Email", "value": "ceo@acme.test", "quote": "Reach her at ceo@acme.test",
             "about_principal": "yes", "relation": "email"},           # not on the page
            {"type": "Email", "value": "jane@acme.test", "quote": "Reach her at jane@acme.test",
             "about_principal": "no", "relation": "someone else"}]}
        hits, rejected = ground(data, text, [], "https://p.test")
        self.assertEqual(rejected, 1)
        self.assertEqual(hits[0].confidence, 0.8)
        self.assertTrue(hits[1].third_party)
        self.assertEqual(hits[0].rel, "LLM_EMPLOYER")

    def test_llm_client_cost_refusal_and_fallback(self):
        usage = SimpleNamespace(input_tokens=1000, output_tokens=100, cache_read_input_tokens=0,
                                cache_creation_input_tokens=0)
        ok = SimpleNamespace(stop_reason="end_turn", usage=usage, model="claude-opus-5-5",
                             content=[SimpleNamespace(type="text", text='{"a": 1}')])
        client = mock.MagicMock()
        client.beta.messages.create.return_value = ok
        llm = LLM(client=client)
        data, cost, model = llm.structured("resolver", "sys", "user", {"type": "object"})
        self.assertEqual(data, {"a": 1})
        self.assertAlmostEqual(cost, (1000 * 4 + 100 * 20) / 1e6)
        kwargs = client.beta.messages.create.call_args.kwargs
        self.assertEqual(kwargs["fallbacks"], "default")
        self.assertEqual(kwargs["output_config"]["format"]["type"], "json_schema")
        client.messages.create.return_value = SimpleNamespace(stop_reason="refusal", usage=usage, content=[])
        with self.assertRaises(LLMError):
            llm.structured("extractor", "sys", "user", {"type": "object"})  # haiku: plain endpoint

    def _graph(self):
        acct = Hit(T.ACCOUNT, "https://maybe.test/jdoe1985", "HAS_ACCOUNT", 0.7)
        sure = Hit(T.ACCOUNT, "https://sure.test/jdoe1985", "HAS_ACCOUNT", 0.95)
        return Fake("m", {T.USERNAME}, {"jdoe1985": [acct, sure]})

    def test_resolver_skeptic_and_planner_passes(self):
        search = Fake("search", {T.QUERY}, {})
        search.requires_corroboration = False

        def planner(user):
            return {"queries": [{"query": '"jdoe1985" resume', "rationale": "cv"},
                                {"query": "random unrelated person", "rationale": "x"}], "boosts": []}
        llm = FakeLLM({"resolver": {"evidence_for": ["x"], "evidence_against": [], "verdict": "strong_for",
                                    "reason": "r"},
                       "skeptic": {"alternative_explanations": ["could be a namesake"], "verdict": "doubtful",
                                   "what_would_confirm": "y"},
                       "planner": planner})
        eng = Engine(self.store, self.ev, [self._graph(), search], EngineConfig(rounds=2), llm=llm)
        eng.seed(T.USERNAME, "jdoe1985")
        run(eng.run())
        roles = [r for r, _ in llm.calls]
        self.assertIn("resolver", roles)
        self.assertIn("skeptic", roles)
        self.assertIn("planner", roles)
        self.assertEqual(search.calls, ['"jdoe1985" resume'])  # ungrounded query rejected
        self.assertIsNone(self.ent(T.QUERY, "random unrelated person"))
        maybe = self.ent(T.ACCOUNT, "https://maybe.test/jdoe1985")
        self.assertEqual(json.loads(maybe["features"])["x"]["llm_adjudication"], 2.0)
        md = render(self.store)
        self.assertIn("CONTESTED", md)
        self.assertIn("adjudications", md)

    def test_llm_passes_respect_budget(self):
        llm = FakeLLM({"resolver": {"evidence_for": [], "evidence_against": [], "verdict": "neutral", "reason": ""},
                       "skeptic": {"alternative_explanations": [], "verdict": "holds", "what_would_confirm": ""},
                       "planner": {"queries": [], "boosts": []}})
        eng = Engine(self.store, self.ev, [self._graph()], EngineConfig(rounds=2, budget_usd=0.0), llm=llm)
        eng.seed(T.USERNAME, "jdoe1985")
        run(eng.run())
        self.assertEqual(llm.calls, [])

    def test_assessment_not_repeated_without_new_evidence(self):
        llm = FakeLLM({"resolver": {"evidence_for": [], "evidence_against": [], "verdict": "neutral", "reason": ""},
                       "skeptic": {"alternative_explanations": [], "verdict": "holds", "what_would_confirm": ""},
                       "planner": {"queries": [], "boosts": []}})
        eng = Engine(self.store, self.ev, [self._graph()], EngineConfig(rounds=2), llm=llm)
        eng.seed(T.USERNAME, "jdoe1985")
        run(eng.run())
        n = len([r for r, _ in llm.calls if r != "planner"])
        run(eng.run())
        self.assertEqual(len([r for r, _ in llm.calls if r != "planner"]), n)

    def test_planner_failure_does_not_stop_run(self):
        llm = FakeLLM({"resolver": LLMError("boom"), "skeptic": LLMError("boom"), "planner": LLMError("boom")})
        eng = Engine(self.store, self.ev, [self._graph()], EngineConfig(rounds=2), llm=llm)
        eng.seed(T.USERNAME, "jdoe1985")
        run(eng.run())
        self.assertGreater(json.loads(self.store.last_run()["result"])["llm"][0]["failed"], 0)


# ---------------------------------------------------------------- phase 5
class Phase5(Base):
    def test_risks(self):
        hits = [Hit(T.ADDRESS, "12 Oak Street, Austin, TX", "BROKER_HOME_ADDRESS", 0.9),
                Hit(T.BREACH, "Breach X", "IN_BREACH", 1.0, raw={"DataClasses": ["Email addresses", "Passwords"]}),
                Hit(T.PHONE, "+15125550100", "BROKER_PHONE", 0.9)]
        twilio = Fake("twilio", {T.PHONE}, {"+15125550100": Result([], [], {"line_type": "mobile"})})
        eng = self.engine([Fake("pdl", {T.EMAIL}, {"jane@x.test": hits}), twilio])
        eng.seed(T.EMAIL, "jane@x.test")
        run(eng.run())
        titles = {r.title: r for r in assess_risks(self.store)}
        self.assertIn("Street address is publicly available", titles)
        self.assertEqual(titles["Accounts exposed in data breaches"].severity, "high")
        self.assertEqual(titles["Phone number is discoverable"].severity, "high")
        md = render(self.store)
        self.assertIn("Risks and remediation", md)
        self.assertLess(md.index("Risks and remediation"), md.index("Findings attributed"))

    def test_monitoring_changes(self):
        table = {"jdoe": [Hit(T.EMAIL, "old@x.test", "F", 1.0)]}
        c = Fake("a", {T.USERNAME}, table)
        eng = self.engine([c])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        table["jdoe"] = [Hit(T.EMAIL, "new@x.test", "F", 1.0)]
        self.store.requeue_stale("9999-01-01")
        run(self.engine([c]).run())
        diff = exports.changes(self.store)
        self.assertEqual([e["value"] for e in diff["new"]], ["new@x.test"])
        self.assertEqual([e["value"] for e in diff["gone"]], ["old@x.test"])
        self.assertIn("No longer found", render(self.store))

    def test_manifest_verify_export(self):
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [Hit(T.EMAIL, "e@x.test", "F", 1.0, evidence=b"raw")]})])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        with mock.patch.dict(os.environ, {"OSINT_HARNESS_MANIFEST_KEY": "k"}):
            m = exports.manifest(self.store, self.dir / "m.json")
        self.assertTrue(m["signed"])
        doc = json.loads((self.dir / "m.json").read_text())
        self.assertEqual(doc["entries"][-1]["chain"], doc["head"])
        self.assertEqual(exports.verify_evidence(self.store, self.ev)["corrupt"], [])
        sha = doc["entries"][0]["evidence_sha256"]
        (self.ev.root / sha).write_bytes(b"tampered")
        self.assertEqual(exports.verify_evidence(self.store, self.ev)["corrupt"], [sha])
        out = exports.export_graph(self.store, self.dir / "graph")
        self.assertEqual(out["edges"], 1)
        self.assertTrue((self.dir / "graph" / "nodes.csv").exists())

    @unittest.skipUnless(os.name == "nt", "DPAPI is Windows-only")
    def test_seal_roundtrip_dpapi(self):
        eng = self.engine([Fake("a", {T.USERNAME}, {"jdoe": [Hit(T.EMAIL, "e@x.test", "F", 1.0, evidence=b"raw")]})])
        eng.seed(T.USERNAME, "jdoe")
        run(eng.run())
        self.store.close()
        evdir = self.ev.root
        out = seal.seal(self.db, evdir, "dpapi")
        self.assertFalse(self.db.exists())
        self.assertFalse(evdir.exists())
        self.assertNotIn(b"e@x.test", out.read_bytes())
        seal.unseal(self.db, evdir)
        self.store = Store(self.db)
        self.assertIsNotNone(self.ent(T.EMAIL, "e@x.test"))
        self.assertEqual(len(list(evdir.iterdir())), 1)

    def test_unseal_rejects_path_traversal(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("../evil.txt", "x")
        with mock.patch.object(seal, "_open", return_value=buf.getvalue()):
            p = self.dir / "x.db"
            seal.sealed_path(p).write_bytes(b"stub")
            with self.assertRaisesRegex(ValueError, "unexpected path"):
                seal.unseal(p, self.dir / "x_evidence")


class CliPhases(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_label_review_entities_merge_queue(self):
        with tempfile.TemporaryDirectory() as d:
            db, consent = Path(d) / "e.db", Path(d) / "c.txt"
            consent.write_text("signed")
            self.run_cli("--db", str(db), "init", "--principal", "Jane Principal", "--consent", str(consent))
            self.run_cli("--db", str(db), "seed", "--email", "jane.principal@example.org",
                         "--address", "Austin, TX")
            self.run_cli("--db", str(db), "run", "--collectors", "derive")
            rc, out, _ = self.run_cli("--db", str(db), "entities")
            self.assertEqual(rc, 0)
            self.assertIn("jane.principal", out)
            rc, out, _ = self.run_cli("--db", str(db), "label", "Username:jane.principal", "--verdict", "confirmed")
            self.assertEqual(rc, 0, out)
            rc, out, _ = self.run_cli("--db", str(db), "entities", "--type", "Username")
            self.assertIn("0.99", out)
            self.assertIn("confirmed", out)
            rc, _, err = self.run_cli("--db", str(db), "label", "Email:jane.principal@example.org",
                                      "--verdict", "namesake")
            self.assertEqual(rc, 1)  # seeds cannot be labelled away
            self.assertEqual(self.run_cli("--db", str(db), "review")[0], 0)
            self.assertEqual(self.run_cli("--db", str(db), "queue")[0], 0)
            rc, out, _ = self.run_cli("--db", str(db), "report")
            self.assertIn("analyst: confirmed", out)

    def test_sealed_engagement_requires_unseal(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "e.db"
            seal.sealed_path(db).write_bytes(b"x")
            rc, _, err = self.run_cli("--db", str(db), "status")
            self.assertEqual(rc, 1)
            self.assertIn("unseal", err)

    def test_llm_flag_without_sdk_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            db, consent = Path(d) / "e.db", Path(d) / "c.txt"
            consent.write_text("signed")
            self.run_cli("--db", str(db), "init", "--principal", "P", "--consent", str(consent))
            with mock.patch.object(LLM, "available", return_value=(False, "anthropic package not installed")):
                rc, _, err = self.run_cli("--db", str(db), "run", "--llm")
            self.assertEqual(rc, 1)
            self.assertIn("anthropic", err)


if __name__ == "__main__":
    unittest.main()
