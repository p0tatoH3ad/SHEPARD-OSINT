"""Associates: third parties are logged with whose selector it is and how they relate to the
principal, grouped per person, and never expanded."""
import asyncio
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from shepard_osint.__main__ import main as cli
from shepard_osint.collectors.llm_extract import ground
from shepard_osint.models import EntityType as T, Hit, normalize_relationship
from shepard_osint.report import render

from .test_core import Base, Fake


def run(coro):
    return asyncio.run(coro)


class Associates(Base):
    def _spouse_graph(self):
        spouse = Hit(T.ACCOUNT, "https://ig.test/johnd", "LLM_PRINCIPAL_S_HUSBAND", 0.5, third_party=True,
                     belongs_to="John Doe", relationship="spouse_partner",
                     children=[Hit(T.EMAIL, "john@d.test", "PROFILE_EMAIL", 0.9),
                               Hit(T.PHONE, "+15125550199", "PROFILE_PHONE", 0.9)])
        follow = Fake("follow", {T.EMAIL, T.PHONE, T.ACCOUNT}, {})
        follow.requires_corroboration, follow.min_confidence = False, 0.0
        eng = self.engine([Fake("m", {T.USERNAME}, {"janep": [spouse]}), follow])
        eng.seed(T.USERNAME, "janep")
        run(eng.run())
        return follow

    def test_relationship_logged_grouped_and_not_expanded(self):
        follow = self._spouse_graph()
        (a,) = self.store.associates()
        self.assertEqual((a["name"], a["relationship"], a["selectors"]), ("John Doe", "spouse_partner", 3))
        self.assertEqual({e["value"] for e in self.store.associate_entities(a["id"])},
                         {"https://ig.test/johnd", "john@d.test", "+15125550199"})
        self.assertEqual(follow.calls, [])  # recorded only: nothing about the spouse was collected
        self.assertIn("LLM_PRINCIPAL_S_HUSBAND", a["basis"])

    def test_report_lists_associates_without_their_selector_values(self):
        self._spouse_graph()
        md = render(self.store)
        self.assertIn("Associates (recorded, not investigated)", md)
        section = md.split("## Associates")[1].split("##")[0]
        self.assertIn("spouse partner", section)
        self.assertIn("1 Account, 1 Email, 1 Phone", section)
        self.assertNotIn("john@d.test", section)

    def test_specific_relationship_replaces_unknown_but_not_analyst(self):
        a = self.store.ensure_associate("Sam Roe", "unknown")
        self.assertEqual(self.store.ensure_associate("sam  roe", "brother"), a)  # same person, normalised
        self.assertEqual(self.store.associates()[0]["relationship"], "sibling")
        self.store.ensure_associate("Sam Roe", "colleague", "analyst note", set_by="analyst")
        self.store.ensure_associate("Sam Roe", "friend")  # a collector cannot override the analyst
        self.assertEqual(self.store.associates()[0]["relationship"], "colleague")

    def test_merge_keeps_associate(self):
        self._spouse_graph()
        aid = self.store.associates()[0]["id"]
        other = self.store.upsert_entity("Email", "johnd@alt.test", 0.5, 2, is_third_party=True)[0]
        email = self.store.conn.execute("SELECT id FROM entity WHERE value='john@d.test'").fetchone()[0]
        self.store.merge(email, other)
        self.assertEqual(self.store.entity(other)["associate_id"], aid)


class Extraction(unittest.TestCase):
    def test_llm_findings_carry_owner_and_relationship_only_if_on_page(self):
        text = "Jane Principal and her husband John Doe (john@d.test) live in Austin. Contact bob@x.test."
        data = {"page_about_principal": "yes", "findings": [
            {"type": "Email", "value": "john@d.test", "quote": "John Doe (john@d.test)", "about_principal": "no",
             "relation": "husband's email", "belongs_to": "John Doe", "relationship_to_principal": "spouse_partner"},
            {"type": "Email", "value": "bob@x.test", "quote": "Contact bob@x.test", "about_principal": "no",
             "relation": "contact", "belongs_to": "Bob Invented", "relationship_to_principal": "friend"}]}
        hits, rejected = ground(data, text, [], "https://p.test")
        self.assertEqual(rejected, 0)
        self.assertEqual((hits[0].belongs_to, hits[0].relationship), ("John Doe", "spouse_partner"))
        self.assertEqual((hits[1].belongs_to, hits[1].relationship), (None, None))  # name not on the page

    def test_normalize_relationship(self):
        self.assertEqual(normalize_relationship("Wife"), "spouse_partner")
        self.assertEqual(normalize_relationship("step-daughter"), "child")
        self.assertEqual(normalize_relationship("co-worker"), "colleague")
        self.assertEqual(normalize_relationship(""), "unknown")
        self.assertEqual(normalize_relationship("neighbour"), "other")


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_assign_and_list(self):
        with tempfile.TemporaryDirectory() as d:
            db, consent = Path(d) / "e.db", Path(d) / "c.txt"
            consent.write_text("signed")
            self.run_cli("--db", str(db), "init", "--principal", "Jane Principal", "--consent", str(consent))
            self.run_cli("--db", str(db), "seed", "--email", "jane.principal@work.test")
            self.run_cli("--db", str(db), "run", "--collectors", "derive")  # work.test domain -> third party
            rc, out, err = self.run_cli("--db", str(db), "associate", "Domain:work.test", "--name", "Acme Corp",
                                        "--relationship", "colleague", "--note", "employer domain")
            self.assertEqual(rc, 0, err)
            rc, out, _ = self.run_cli("--db", str(db), "associates", "--show")
            self.assertIn("colleague", out)
            self.assertIn("work.test", out)
            rc, _, err = self.run_cli("--db", str(db), "associate", "Username:jane.principal", "--name", "X",
                                      "--relationship", "friend")
            self.assertEqual(rc, 1)  # attributed to the principal, not a third party
            self.assertIn("namesake", err)


if __name__ == "__main__":
    unittest.main()
