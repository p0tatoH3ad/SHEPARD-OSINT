"""Face matching: consent gate, reference selection, score boost, revocation, schema upgrade.
The OpenCV worker is replaced by a fake that returns chosen similarities."""
import asyncio
import os
import sqlite3
import unittest
from pathlib import Path
from unittest import mock
import unittest.mock

from shepard_osint import faces
from shepard_osint.db import Store
from shepard_osint.engine import Engine, EngineConfig
from shepard_osint.models import EntityType as T, Hit

from .test_core import Base, Fake

IMG = {"a": "https://pics.example/a.jpg", "b": "https://pics.example/b.jpg", "c": "https://pics.example/c.jpg",
       "t": "https://pics.example/t.jpg"}


class Faces(Base):
    def setUp(self):
        super().setUp()
        maigret = Fake("maigret", {T.USERNAME}, {"janep": [
            Hit(T.ACCOUNT, "https://social.example/janep", "HAS_ACCOUNT", 0.9,
                children=[Hit(T.IMAGE, IMG["a"], "PROFILE_IMAGE", 0.9)]),
            Hit(T.ACCOUNT, "https://forum.example/janep", "HAS_ACCOUNT", 0.6,
                children=[Hit(T.IMAGE, IMG["b"], "PROFILE_IMAGE", 0.9)]),
            Hit(T.ACCOUNT, "https://other.example/janep", "HAS_ACCOUNT", 0.6,
                children=[Hit(T.IMAGE, IMG["c"], "PROFILE_IMAGE", 0.9)]),
            Hit(T.ACCOUNT, "https://spouse.example/john", "HAS_ACCOUNT", 0.6, third_party=True,
                children=[Hit(T.IMAGE, IMG["t"], "PROFILE_IMAGE", 0.9, third_party=True)])]})
        image = Fake("image", {T.IMAGE}, {u: [Hit(T.IMAGE, f"sha256:{k}", "IMAGE_CONTENT", 1.0, u, evidence=f"bytes-{k}".encode())]
                                          for k, u in IMG.items()})
        image.acts_on_unverified, image.requires_corroboration, image.min_confidence = True, False, 0.0
        self.engine = Engine(self.store, self.ev, [maigret, image], EngineConfig(strong_threshold=0.75))
        self.engine.seed(T.USERNAME, "janep")
        asyncio.run(self.engine.run())
        self.bio = self.dir / "biometric-consent.pdf"
        self.bio.write_bytes(b"signed biometric consent")
        self.calls = []

    def ent(self, value):
        return self.store.resolve_ref(f"{'Image' if value.endswith('.jpg') else 'Account'}:{value}")

    def fake_worker(self, sims):
        def run(request):
            self.calls.append(request)
            names = {f"bytes-{k}": k for k in IMG}
            out = []
            for path in request["candidates"]:
                key = names[Path(path).read_bytes().decode()]
                out.append({"faces": 1, "best": sims.get(key), "ref": 0})
            return {"refs": [{"faces": 1, "used": True} for _ in request["refs"]], "candidates": out}
        return run

    def test_needs_biometric_consent(self):
        res = faces.face_pass(self.store, self.ev, run=self.fake_worker({}))
        self.assertIn("biometric consent", res["skipped"])
        self.assertEqual(self.calls, [])
        with self.assertRaises(RuntimeError):
            faces.seed_photo(self.engine, self.bio)
        faces.grant_consent(self.store, self.bio)
        self.bio.write_bytes(b"edited after signing")
        self.assertIn("changed", faces.face_pass(self.store, self.ev, run=self.fake_worker({}))["skipped"])

    def test_confirmed_account_photo_boosts_matching_photos(self):
        faces.grant_consent(self.store, self.bio)
        self.assertEqual(faces.face_pass(self.store, self.ev, run=self.fake_worker({}))["references"], 0)
        social = self.ent("https://social.example/janep")
        self.store.set_label(social["id"], "confirmed")
        forum_before = self.ent("https://forum.example/janep")["confidence"]
        other_before = self.ent("https://other.example/janep")["confidence"]
        res = faces.face_pass(self.store, self.ev, run=self.fake_worker({"b": 0.82, "c": 0.12}))
        self.assertEqual((res["references"], res["compared"], res["matches"]), (1, 2, 1))
        sent = [Path(p).read_bytes() for p in self.calls[-1]["candidates"]]
        self.assertNotIn(b"bytes-t", sent)                       # third party's photo is never compared
        self.assertNotIn(b"bytes-a", sent)                       # the reference itself is not a candidate
        self.engine.resolver.rescore_all()
        forum = self.ent("https://forum.example/janep")
        self.assertGreater(forum["confidence"], forum_before + 0.2)
        self.assertIn("face match", self.ent_explain(forum))
        self.assertAlmostEqual(self.ent("https://other.example/janep")["confidence"], other_before, places=3)
        # cached per reference set: a second pass does no new work
        self.assertEqual(faces.face_pass(self.store, self.ev, run=self.fake_worker({}))["compared"], 0)
        # revoking deletes every result and the boost goes away
        self.assertEqual(faces.revoke_consent(self.store), 2)
        self.engine.resolver.rescore_all()
        self.assertAlmostEqual(self.ent("https://forum.example/janep")["confidence"], forum_before, places=3)

    def ent_explain(self, e):
        from shepard_osint.resolve import explain
        return explain(self.store.entity(e["id"])["features"])

    def test_agent_strong_for_makes_a_reference_but_matches_do_not(self):
        faces.grant_consent(self.store, self.bio)
        social = self.ent("https://social.example/janep")
        self.store.add_assessment(social["id"], "resolver", "agent", "agent", {"verdict": "strong_for", "reason": "x"}, 0.0)
        self.store.conn.execute("UPDATE entity SET confidence=0.95 WHERE id=?", (social["id"],))
        refs = {r["value"] for r in faces.references(self.store)}
        self.assertEqual(refs, {IMG["a"]})
        self.store.add_assessment(social["id"], "skeptic", "agent", "agent", {"verdict": "doubtful"}, 0.0)
        self.assertEqual(faces.references(self.store), [])        # doubted: not a reference
        # a strong face match never turns an image into a reference (no snowballing)
        self.store.set_label(social["id"], "confirmed")
        faces.face_pass(self.store, self.ev, run=self.fake_worker({"b": 0.9}))
        self.assertEqual({r["value"] for r in faces.references(self.store)}, {IMG["a"]})

    def test_photo_seed_is_a_reference(self):
        faces.grant_consent(self.store, self.bio)
        photo = self.dir / "me.jpg"
        photo.write_bytes(b"bytes-a")
        eid = faces.seed_photo(self.engine, photo)
        self.assertTrue(self.store.entity(eid)["value"].startswith(faces.PHOTO_PREFIX))
        self.assertIn(eid, {r["id"] for r in faces.references(self.store)})

    def test_crafted_photo_values_cannot_reach_files(self):
        faces.grant_consent(self.store, self.bio)
        for bad in (r"photo:sha256:..\..\consent.pdf", "photo:sha256:" + "a" * 64):
            eid, _ = self.store.upsert_entity("Image", bad, 0.9, 1)
            self.store.set_label(eid, "confirmed")
            row = self.store.entity(eid)
            self.assertFalse(faces._is_photo(row))                 # not seeded: never a photo reference
        traversal = {"value": "photo:sha256:../../consent.pdf", "id": "x"}
        self.assertIsNone(faces._image_evidence(self.store, traversal))

    def strong_for(self, account, conf=0.95):
        e = self.ent(account)
        self.store.add_assessment(e["id"], "resolver", "agent", "agent", {"verdict": "strong_for", "reason": "x"}, 0.0)
        self.store.conn.execute("UPDATE entity SET confidence=? WHERE id=?", (conf, e["id"]))
        self.store.conn.commit()
        return e

    def test_review_matched_photo_never_becomes_a_reference(self):
        faces.grant_consent(self.store, self.bio)
        self.store.set_label(self.ent("https://social.example/janep")["id"], "confirmed")
        faces.face_pass(self.store, self.ev, run=self.fake_worker({"b": 0.9}))
        self.engine.resolver.rescore_all()
        # the agent now calls the face-boosted account strong_for: it must not become a reference
        self.strong_for("https://forum.example/janep", conf=0.99)
        self.assertEqual({r["value"] for r in faces.references(self.store)}, {IMG["a"]})

    def test_review_agent_references_are_account_profile_photos_only_and_capped(self):
        faces.grant_consent(self.store, self.bio)
        img = self.ent(IMG["c"])  # an image entity assessed strong_for directly: not a reference
        self.store.add_assessment(img["id"], "resolver", "agent", "agent", {"verdict": "strong_for"}, 0.0)
        self.store.conn.execute("UPDATE entity SET confidence=0.99 WHERE id=?", (img["id"],))
        self.assertEqual(faces.references(self.store), [])
        for acct in ("https://social.example/janep", "https://forum.example/janep", "https://other.example/janep"):
            self.strong_for(acct)
        with unittest.mock.patch.object(faces, "MAX_AGENT_REFS", 2):
            self.assertEqual(len(faces.references(self.store)), 2)

    def test_review_stale_results_are_cleared_and_stop_counting(self):
        faces.grant_consent(self.store, self.bio)
        social = self.ent("https://social.example/janep")
        self.store.set_label(social["id"], "confirmed")
        before = self.ent("https://forum.example/janep")["confidence"]
        faces.face_pass(self.store, self.ev, run=self.fake_worker({"b": 0.9}))
        self.engine.resolver.rescore_all()
        boosted = self.ent("https://forum.example/janep")["confidence"]
        self.assertGreater(boosted, before)
        # biometric consent document edited: results stop counting at the next rescore, before any pass
        self.bio.write_bytes(b"tampered")
        self.engine.resolver.rescore_all()
        self.assertAlmostEqual(self.ent("https://forum.example/janep")["confidence"], before, places=3)
        self.bio.write_bytes(b"signed biometric consent")
        self.engine.resolver.rescore_all()
        self.assertAlmostEqual(self.ent("https://forum.example/janep")["confidence"], boosted, places=3)
        # the only reference is rejected: the next pass deletes the results it produced
        self.store.set_label(social["id"], "rejected")
        res = faces.face_pass(self.store, self.ev, run=self.fake_worker({}))
        self.assertEqual(res["cleared"], 2)
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM face_match").fetchone()[0], 0)

    def test_review_consent_rules(self):
        with self.assertRaises(ValueError):
            faces.grant_consent(self.store, self.consent)  # must be its own document
        faces.grant_consent(self.store, self.bio)
        self.store.set_label(self.ent("https://social.example/janep")["id"], "confirmed")
        faces.face_pass(self.store, self.ev, run=self.fake_worker({"b": 0.9}))
        faces.grant_consent(self.store, self.bio)  # a re-grant starts from no results
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM face_match").fetchone()[0], 0)
        plan = faces.plan_pass(self.store, self.ev)
        faces.revoke_consent(self.store)  # revoked while the worker "runs"
        out = self.fake_worker({"b": 0.9})(plan["request"])
        self.assertIn("skipped", faces.record_pass(self.store, plan, out))
        self.assertEqual(self.store.conn.execute("SELECT COUNT(*) FROM face_match").fetchone()[0], 0)

    def test_review_learning_cannot_flip_the_face_weight(self):
        from shepard_osint.config import bound_weights
        self.assertEqual(bound_weights({"face_match": -4.0})["face_match"], 0.0)
        self.assertEqual(bound_weights({"face_match": 9.0})["face_match"], 3.0)

    def test_review_group_photo_counts_as_probable_and_pages_get_nothing(self):
        self.assertEqual(faces.feature((0.9, 3)), 0.5)
        faces.grant_consent(self.store, self.bio)
        self.assertIsNone(faces.similarity_for(self.store, self.store.resolve_ref("Username:janep")))

    def test_feature_thresholds(self):
        self.assertEqual(faces.feature(None), 0.0)
        self.assertEqual(faces.feature(0.30), 0.0)
        self.assertEqual(faces.feature(0.44), 0.0)
        self.assertEqual(faces.feature(0.50), 0.5)
        self.assertEqual(faces.feature(0.80), 1.0)


@unittest.skipUnless(os.environ.get("SHEPARD_OSINT_FACE_TEST_DIR"),
                     "set SHEPARD_OSINT_FACE_TEST_DIR to a folder with the two models, ref.jpg, same.jpg, other.jpg")
class RealWorker(unittest.TestCase):
    """End to end through faces._run_worker and the OpenCV worker, with real models and photos."""

    def test_same_person_matches_and_other_does_not(self):
        d = Path(os.environ["SHEPARD_OSINT_FACE_TEST_DIR"])
        models = {k: d / name for k, (name, _, _) in faces.MODELS.items()}
        with mock.patch.object(faces, "model_paths", return_value=models):
            out = faces._run_worker({"refs": [str(d / "ref.jpg")],
                                     "candidates": [str(d / "same.jpg"), str(d / "other.jpg"), str(d / "missing.jpg")]})
        self.assertEqual(out["references_used"], 1)
        same, other, missing = out["candidates"]
        self.assertGreaterEqual(same["best"], faces.STRONG)
        self.assertLess(other["best"], faces.MATCH)
        self.assertEqual(missing["faces"], 0)


class Upgrade(unittest.TestCase):
    def test_v4_database_upgrades_in_place(self):
        import tempfile
        from pathlib import Path
        d = Path(tempfile.mkdtemp())
        (d / "c.txt").write_text("consent")
        s = Store(d / "x.db")
        s.create_engagement("P", d / "c.txt", 30)
        s.conn.execute("DROP TABLE face_match")
        s.conn.execute("DROP TABLE biometric_consent")
        s.conn.execute("PRAGMA user_version = 4")
        s.conn.commit()
        s.close()
        s = Store(d / "x.db")
        self.assertEqual(s.conn.execute("PRAGMA user_version").fetchone()[0], 5)
        s.conn.execute("SELECT * FROM face_match").fetchall()
        self.assertEqual(s.engagement()["principal_name"], "P")
        s.close()
        c = sqlite3.connect(d / "x.db")
        c.execute("PRAGMA user_version = 3")
        c.commit()
        c.close()
        with self.assertRaises(RuntimeError):
            Store(d / "x.db")


if __name__ == "__main__":
    unittest.main()
