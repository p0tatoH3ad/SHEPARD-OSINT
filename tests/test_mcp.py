"""MCP server: protocol handling and policy enforcement in every tool."""
import asyncio
import io
import json
import unittest
from unittest import mock

from shepard_osint.collectors.base import HttpResponse
from shepard_osint.collectors.page import PageFetch
from shepard_osint.engine import Engine, EngineConfig
from shepard_osint.mcp_server import TOOLS, HarnessServer, serve
from shepard_osint.models import EntityType as T, Hit

from .test_core import Base, Fake

PAGE = """<html><head><title>About Jane Principal</title></head><body>
<p>Jane Principal lives in Austin. Email jane.p@example.org. Her husband John Doe runs a bakery.</p>
<a href="https://github.com/janep">GitHub</a></body></html>"""


def call(server, _tool, **args):
    resp = asyncio.run(server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": _tool, "arguments": args}}))
    res = resp["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


class Server(Base):
    def setUp(self):
        super().setUp()
        self.page = PageFetch()

        async def fake_fetch(url, accept, max_bytes, **kw):
            return HttpResponse(200, PAGE.encode(), url, {"content-type": "text/html"})
        self.page.fetch_public = fake_fetch
        self.search = Fake("search", {T.QUERY}, {})
        self.search.requires_corroboration, self.search.unverified_output = False, True
        self.broker = Fake("pdl", {T.EMAIL}, {})
        self.maigret = Fake("maigret", {T.USERNAME}, {"janep": [
            Hit(T.ACCOUNT, "https://about.test/jane", "HAS_ACCOUNT", 0.8)]})
        self.engine = Engine(self.store, self.ev, [self.page, self.search, self.broker, self.maigret],
                             EngineConfig(), {"twilio": "TWILIO keys not set"})
        self.engine.seed(T.USERNAME, "janep")
        self.engine.seed(T.PERSON, "Jane Principal")
        self.server = HarnessServer(self.engine)

    def test_protocol(self):
        init = asyncio.run(self.server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                               "params": {"protocolVersion": "2025-06-18"}}))
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("tools", init["result"]["capabilities"])
        self.assertIsNone(asyncio.run(self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"})))
        tools = asyncio.run(self.server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        self.assertEqual(len(tools["result"]["tools"]), len(TOOLS))
        bad = asyncio.run(self.server.handle({"jsonrpc": "2.0", "id": 3, "method": "nope"}))
        self.assertEqual(bad["error"]["code"], -32601)
        out, err = call(self.server, "no_such_tool")
        self.assertTrue(err)

    def test_stdio_roundtrip(self):
        reqs = b"".join(json.dumps(m).encode() + b"\n" for m in (
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}}))
        out = io.BytesIO()
        asyncio.run(serve(self.server, io.BytesIO(reqs), out))
        lines = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(sorted(l["id"] for l in lines), [1, 2])
        status = json.loads(next(l for l in lines if l["id"] == 2)["result"]["content"][0]["text"])
        self.assertEqual(status["principal"], "Jane Principal")
        self.assertIn("twilio", status["sources_unavailable"])

    def test_agent_investigation_flow(self):
        out, err = call(self.server, "run_source", ref="Username:janep", source="maigret")
        self.assertFalse(err, out)
        acct = out["produced"][0]["id"]
        again, _ = call(self.server, "run_source", ref="Username:janep", source="maigret")
        self.assertTrue(again["already_run"])  # no duplicate spend
        page, err = call(self.server, "read_page", url="https://about.test/jane")
        self.assertFalse(err, page)
        self.assertIn("UNTRUSTED", page["untrusted"])
        self.assertIn("lives in Austin", page["text"])
        rec, err = call(self.server, "record_finding", page_url="https://about.test/jane", type="Address",
                        value="Austin", quote="Jane Principal lives in Austin", about_principal="yes",
                        relation="home city")
        self.assertFalse(err, rec)
        self.assertTrue(rec["recorded"]["unverified"])
        spouse, err = call(self.server, "record_finding", page_url="https://about.test/jane", type="Person",
                           value="John Doe", quote="Her husband John Doe runs a bakery", about_principal="no",
                           relation="husband", belongs_to="John Doe", relationship_to_principal="spouse_partner")
        self.assertFalse(err, spouse)
        self.assertEqual(self.store.associates()[0]["relationship"], "spouse_partner")
        a, err = call(self.server, "assess", ref=acct, role="resolver", verdict="strong_for",
                      reasoning="profile names the principal and her city")
        self.assertGreater(a["after"], a["before"])
        rep, err = call(self.server, "report")
        self.assertFalse(err, rep)

    def test_ungrounded_findings_are_refused(self):
        call(self.server, "run_source", ref="Username:janep", source="maigret")
        call(self.server, "read_page", url="https://about.test/jane")
        out, err = call(self.server, "record_finding", page_url="https://about.test/jane", type="Phone",
                        value="+15125550100", quote="call +15125550100", about_principal="yes", relation="phone")
        self.assertTrue(err)
        self.assertIn("not grounded", out["error"])
        out, err = call(self.server, "record_finding", page_url="https://never-fetched.test/", type="Email",
                        value="a@b.test", quote="a@b.test", about_principal="yes", relation="x")
        self.assertTrue(err)

    def test_search_must_contain_a_known_selector(self):
        out, err = call(self.server, "search_web", query="John Doe bakery", rationale="spouse")
        self.assertTrue(err)
        self.assertIn("selector", out["error"])
        out, err = call(self.server, "search_web", query='"Jane Principal" Austin', rationale="mentions")
        self.assertFalse(err, out)
        self.assertEqual(self.search.calls, ['"Jane Principal" Austin'])

    def test_third_parties_and_content_leads_are_refused(self):
        call(self.server, "run_source", ref="Username:janep", source="maigret")
        call(self.server, "read_page", url="https://about.test/jane")
        call(self.server, "record_finding", page_url="https://about.test/jane", type="Email",
             value="jane.p@example.org", quote="Email jane.p@example.org", about_principal="yes", relation="email")
        out, err = call(self.server, "run_source", ref="Email:jane.p@example.org", source="pdl")
        self.assertEqual(out.get("refused"), "unverified_content_only")  # page-only lead: no paid lookup
        self.assertEqual(self.broker.calls, [])
        out, err = call(self.server, "mark_associate", ref="Account:https://about.test/jane", name="Someone Else",
                        relationship="other", basis="different person")
        self.assertFalse(err, out)
        out, err = call(self.server, "run_source", ref="Account:https://about.test/jane", source="page", rerun=True)
        self.assertEqual(out.get("refused"), "third_party")
        out, err = call(self.server, "mark_associate", ref="Username:janep", name="X", relationship="other", basis="")
        self.assertTrue(err)  # cannot move the principal's own seed out of scope

    def test_unavailable_source_and_consent_gate(self):
        out, err = call(self.server, "run_source", ref="Username:janep", source="twilio")
        self.assertEqual(out["refused"], "collector_unavailable")
        self.consent.write_bytes(b"tampered")
        out, err = call(self.server, "status")
        self.assertTrue(err)
        self.assertIn("Consent", out["error"])

    def test_sweep_uses_standard_rules_and_restores_agent_mode(self):
        out, err = call(self.server, "sweep", max_tasks=10)
        self.assertFalse(err, out)
        self.assertTrue(self.engine.agent_mode)
        self.assertIn("janep", self.maigret.calls)


if __name__ == "__main__":
    unittest.main()
