"""Client report (HTML/PDF): what is included, how it is grouped, and that scraped text stays inert."""
import asyncio
import unittest
from pathlib import Path
from unittest import mock

from shepard_osint import briefing
from shepard_osint.briefing import build_html, collect
from shepard_osint.engine import Engine, EngineConfig
from shepard_osint.models import EntityType as T, Hit, Result

from .test_core import Base, Fake

EVIL = '<script>alert(1)</script><img src=x onerror=alert(2)>'


class Briefing(Base):
    def setUp(self):
        super().setUp()
        maigret = Fake("maigret", {T.USERNAME}, {"janep": [
            Hit(T.ACCOUNT, "https://github.com/janep", "HAS_ACCOUNT", 0.9),
            Hit(T.ACCOUNT, "https://chess.example/janep", "HAS_ACCOUNT", 0.9)]})
        hibp = Fake("hibp", {T.EMAIL}, {"jane@principal.example": [
            Hit(T.BREACH, "ExampleShop (2021)", "IN_BREACH", 1.0,
                raw={"BreachDate": "2021-03-02", "DataClasses": ["Passwords"]})]})
        holehe = Fake("holehe", {T.EMAIL}, {"jane@principal.example": [
            Hit(T.ACCOUNT, "spotify.com (registered: jane@principal.example)", "REGISTERED_ON", 0.95)]})
        pdl = Fake("pdl", {T.EMAIL}, {"jane@principal.example": [
            Hit(T.PHONE, "+15125550100", "BROKER_PHONE", 0.95), Hit(T.PERSON, EVIL, "BROKER_NAME", 0.95)]})
        twilio = Fake("twilio", {T.PHONE}, {"+15125550100": Result(
            [Hit(T.ORG, "Carrier X", "PHONE_CARRIER", 0.95)], [], {"line_type": "mobile"})})
        self.engine = Engine(self.store, self.ev, [maigret, hibp, holehe, pdl, twilio],
                             EngineConfig(strong_threshold=0.75))
        self.engine.seed(T.USERNAME, "janep")
        self.engine.seed(T.EMAIL, "jane@principal.example")
        asyncio.run(self.engine.run())
        self.store.set_label(self.store.resolve_ref("Account:https://chess.example/janep")["id"], "namesake")
        self.engine.resolver.rescore_all()
        self.data = collect(self.store)

    def test_collect_keeps_confident_findings_only(self):
        titles = {f.title for f in self.data["findings"]}
        self.assertIn("ExampleShop (2021)", titles)
        self.assertIn("spotify.com", titles)               # registration title is the site
        self.assertFalse(any("chess.example" in t for t in titles))  # namesake excluded
        self.assertNotIn("Carrier X", titles)               # carrier folds into the phone
        phone = next(f for f in self.data["findings"] if f.etype == "Phone")
        self.assertIn("Carrier: Carrier X · mobile line", phone.details)
        self.assertEqual(len(self.data["seeds"]), 2)
        self.assertGreaterEqual(self.data["excluded"], 1)
        breach = next(f for f in self.data["findings"] if f.etype == "Breach")
        self.assertEqual(breach.category, "breach")
        self.assertIsNone(breach.shot_url)                  # nothing to screenshot for an API result

    def test_html_escapes_scraped_text_and_has_no_scripts(self):
        doc = build_html(self.data, {})
        self.assertNotIn("<script>", doc)
        self.assertNotIn("<img src=x", doc)
        self.assertIn("&lt;script&gt;", doc)
        self.assertIn("default-src 'none'", doc)            # printing cannot fetch or run anything
        linked = briefing._linkify("Opt out: Spokeo - https://www.spokeo.com/optout <b>")
        self.assertIn('href="https://www.spokeo.com/optout"', linked)  # remediation links are clickable
        self.assertIn("&lt;b&gt;", linked)

    def test_screenshot_card_only_with_image(self):
        gh = next(f for f in self.data["findings"] if "github.com" in f.title)
        doc = build_html(self.data, {gh.shot_url: "data:image/jpeg;base64,AAAA"})
        self.assertEqual(doc.count('class="shot"'), 1)
        self.assertIn('src="data:image/jpeg;base64,AAAA"', doc)

    def test_screenshots_refuse_non_public_urls(self):
        with mock.patch.object(briefing, "_run_browser") as run:
            for url in ("http://127.0.0.1/", "http://localhost/admin", "file:///C:/x", "https://10.0.0.1/",
                        "http://example.com:8080/"):
                self.assertFalse(briefing.screenshot("browser", url, Path("x.jpg")), url)
            run.assert_not_called()

    def test_pdf_requires_browser(self):
        with mock.patch.object(briefing, "find_browser", return_value=None):
            with self.assertRaises(RuntimeError):
                briefing.render_file(self.data, self.dir / "r.pdf")
            out = self.dir / "r.html"
            res = briefing.render_file(self.data, out)
            self.assertTrue(out.exists())
            self.assertEqual(res["screenshots"], 0)


if __name__ == "__main__":
    unittest.main()
