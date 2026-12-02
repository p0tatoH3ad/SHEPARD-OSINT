"""Live UI: source icons in graph data, and the label / retrain endpoints and their request guards."""
import asyncio
import http.client
import json
import threading
import unittest

from shepard_osint.engine import Engine, EngineConfig
from shepard_osint.models import EntityType as T, Hit
from shepard_osint.sources import source_icon
from shepard_osint.ui.server import ReadOnlyStore, UIServer, graph

from .test_core import Base, Fake


class UI(Base):
    def setUp(self):
        super().setUp()
        maigret = Fake("maigret", {T.USERNAME}, {"janep": [
            Hit(T.ACCOUNT, "https://www.instagram.com/janep", "HAS_ACCOUNT", 0.9),
            Hit(T.ACCOUNT, "https://www.linkedin.com/in/janep", "HAS_ACCOUNT", 0.9),
            Hit(T.ACCOUNT, "https://odd.example/janep", "HAS_ACCOUNT", 0.3)]})
        hibp = Fake("hibp", {T.EMAIL}, {"jane@principal.example": [
            Hit(T.BREACH, "ShopRight (2021)", "IN_BREACH", 1.0)]})
        self.engine = Engine(self.store, self.ev, [maigret, hibp], EngineConfig(strong_threshold=0.75))
        self.engine.seed(T.USERNAME, "janep")
        self.engine.seed(T.EMAIL, "jane@principal.example")
        asyncio.run(self.engine.run())
        self.store.close()
        self.srv = UIServer(self.db, 0, "tok-123")
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.srv.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def request(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=30)
        h = {"Host": self.host, **(headers or {})}
        data = json.dumps(body).encode() if isinstance(body, dict) else body
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        try:
            return r.status, json.loads(out)
        except ValueError:
            return r.status, out

    def post(self, path, body, **extra):
        h = {"X-Token": "tok-123", "Content-Type": "application/json", "Origin": f"http://{self.host}"}
        h.update(extra)
        return self.request("POST", path, body, {k: v for k, v in h.items() if v is not None})

    def nodes(self):
        s = ReadOnlyStore(self.db)
        try:
            return {n["value"]: n for n in graph(s)["nodes"]}
        finally:
            s.close()

    def test_graph_marks_where_each_item_was_found(self):
        n = self.nodes()
        self.assertEqual(n["https://www.instagram.com/janep"]["icon"], "instagram")
        self.assertEqual(n["https://www.linkedin.com/in/janep"]["badge"], "in")
        self.assertEqual(n["ShopRight (2021)"]["icon"], "haveibeenpwned")
        self.assertTrue(n["https://odd.example/janep"]["low"])
        self.assertFalse(n["https://www.instagram.com/janep"]["low"])
        self.assertEqual(source_icon({"etype": "URL", "value": "https://m.facebook.com/x"}, [])["icon"], "facebook")

    def test_label_from_ui_updates_scores_and_training(self):
        eid = self.nodes()["https://www.instagram.com/janep"]["id"]
        code, out = self.post("/api/label", {"id": eid, "verdict": "rejected"})
        self.assertEqual(code, 200, out)
        self.assertEqual(out["verdict"], "rejected")
        self.assertLess(out["confidence"], 0.05)
        self.assertEqual(out["training"]["labels"]["rejected"], 1)
        self.assertEqual(self.nodes()["https://www.instagram.com/janep"]["label"], "rejected")
        code, out = self.post("/api/label", {"id": eid, "verdict": "unsure"})
        self.assertEqual((code, out["verdict"]), (200, "unsure"))

    def test_label_guards(self):
        eid = self.nodes()["https://www.instagram.com/janep"]["id"]
        seed = self.nodes()["janep"]["id"]
        body = {"id": eid, "verdict": "rejected"}
        self.assertEqual(self.post("/api/label", body, **{"X-Token": None})[0], 403)          # no token
        self.assertEqual(self.request("POST", "/api/label?t=tok-123", body,                       # token in URL only
                                      {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(self.post("/api/label", body, Origin="http://evil.example")[0], 403)  # another site
        self.assertEqual(self.post("/api/label", body, **{"Content-Type": "text/plain"})[0], 415)  # simple form post
        self.assertEqual(self.post("/api/label", body, Host="evil.example:80")[0], 421)        # DNS rebinding
        self.assertEqual(self.post("/api/label", {"id": eid, "verdict": "delete"})[0], 400)
        self.assertEqual(self.post("/api/label", {"id": seed, "verdict": "rejected"})[0], 400)  # seeds can't be flagged
        self.assertEqual(self.post("/api/label", {"id": "nope", "verdict": "rejected"})[0], 400)
        self.assertEqual(self.post("/api/label", b"x" * 5000)[0], 413)
        self.assertIsNone(self.nodes()["https://www.instagram.com/janep"]["label"])            # nothing written

    def test_retrain_needs_enough_labels(self):
        code, out = self.post("/api/retrain", {})
        self.assertEqual(code, 200)
        self.assertFalse(out["accepted"])
        self.assertIn("need >= 20 labels", out["reason"])

    def test_static_icons_served(self):
        code, out = self.request("GET", "/brand-icons.json")
        self.assertEqual(code, 200)
        self.assertIn("instagram", out["icons"])
        self.assertTrue(all(set(i["path"]) <= set("MmLlHhVvCcSsQqTtAaZz0123456789.,- \n\t")
                            for i in out["icons"].values()))


if __name__ == "__main__":
    unittest.main()
