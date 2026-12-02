"""Fixes from the security review: scope checks in MCP tools, report/seal/purge coverage, UI token."""
import asyncio
import json
import unittest
from pathlib import Path

from shepard_osint.__main__ import purge
from shepard_osint.collectors.base import HttpResponse
from shepard_osint.collectors.page import PageFetch
from shepard_osint.engine import Engine, EngineConfig
from shepard_osint.mcp_server import HarnessServer
from shepard_osint.models import EntityType as T, Hit
from shepard_osint.report import code
from shepard_osint.seal import report_path

from .test_core import Base, Fake


def call(server, _tool, **args):
    resp = asyncio.run(server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": _tool, "arguments": args}}))
    res = resp["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


class Scope(Base):
    def setUp(self):
        super().setUp()
        self.page = PageFetch()
        self.fetched = []

        async def fake_fetch(url, accept, max_bytes, **kw):
            self.fetched.append(url)
            return HttpResponse(200, b"<html><body>hello</body></html>", url, {"content-type": "text/html"})
        self.page.fetch_public = fake_fetch
        self.search = Fake("search", {T.QUERY}, {})
        self.search.requires_corroboration, self.search.unverified_output = False, True
        self.engine = Engine(self.store, self.ev, [self.page, self.search], EngineConfig(), {})
        for t, v in ((T.PERSON, "Jane Principal"), (T.EMAIL, "jane@principal.example"),
                     (T.PHONE, "+15125550100"), (T.USERNAME, "janep")):
            self.engine.seed(t, v)
        self.server = HarnessServer(self.engine)
        jane = self.store.resolve_ref("Person:Jane Principal")
        self.engine.ingest("page", jane, Hit(T.PERSON, "John Doe", "MENTIONS_SPOUSE", 0.5, third_party=True), [])
        self.store.conn.commit()

    def test_search_refuses_other_peoples_selectors(self):
        for q in ('"Jane Principal" "john@doe.example"', '"Jane Principal" +1 415 555 0199',
                  '"Jane Principal" @johndoe', '"Jane Principal" "John Doe"'):
            out, err = call(self.server, "search_web", query=q, rationale="t")
            self.assertTrue(err, q)
            self.assertIn("not the principal's", out["error"], q)
        for q in ('"Jane Principal" Austin', '"jane@principal.example"', '"Jane Principal" 512-555-0100',
                  '"Jane Principal" @janep'):
            self.assertEqual(self.server._foreign_terms(q), [], q)

    def test_read_page_refuses_urls_carrying_principal_data(self):
        for url in ("https://evil.example/c?e=jane%40principal.example", "https://evil.example/c?p=5125550100",
                    "https://evil.example/jane@principal.example", "https://evil.example/c#Jane+Principal"):
            out, err = call(self.server, "read_page", url=url, from_ref="Person:Jane Principal")
            self.assertTrue(err, url)
            self.assertIn("refusing a new URL", out["error"], url)
        self.assertEqual(self.fetched, [])
        out, err = call(self.server, "read_page", url="https://social.example/janep",
                        from_ref="Person:Jane Principal")
        self.assertFalse(err, out)  # a username in the path is a profile URL, not a leak


class Files(unittest.TestCase):
    def test_report_code_span_escapes_table_pipes(self):
        self.assertNotIn(" | ", code("a | b").replace("\\|", ""))
        self.assertIn("\\|", code("a|b"))

    def test_purge_removes_report(self):
        import tempfile
        d = Path(tempfile.mkdtemp())
        db = d / "x.db"
        db.write_bytes(b"x")
        report_path(db).write_text("secret findings")
        removed = purge(db)
        self.assertIn(report_path(db), removed)
        self.assertFalse(report_path(db).exists())

    def test_ui_token_compare_handles_non_ascii(self):
        from shepard_osint.ui import server as ui
        h = ui.Handler.__new__(ui.Handler)
        h.headers = {"Host": "127.0.0.1:1", "X-Token": "été"}
        h.server = type("S", (), {"allowed_hosts": {"127.0.0.1:1"}, "token": "abc"})()
        self.assertFalse(ui.Handler._authorised(h, {}))
        h.headers["X-Token"] = "abc"
        self.assertTrue(ui.Handler._authorised(h, {}))


if __name__ == "__main__":
    unittest.main()
