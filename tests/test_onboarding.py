"""First-run tooling: engagement names, locks, agent tripwire, doctor, demo, workspace, setup locks, wizard."""
import io
import json
import os
import socket
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from shepard_osint import paths
from shepard_osint.__main__ import main


class Paths(unittest.TestCase):
    def test_names_and_placeholders(self):
        root = paths.engagements_root()
        self.assertEqual(paths.resolve_engagement("jdoe"), root / "jdoe" / "jdoe.db")
        self.assertEqual(paths.resolve_engagement(r"D:\x\y.db"), Path(r"D:\x\y.db"))
        for bad in ("<your engagement>", r"C:\path\to\name.db", ""):
            with self.assertRaises(ValueError):
                paths.resolve_engagement(bad)

    def test_stale_lock_is_removed_live_lock_is_not(self):
        d = Path(paths.engagements_root()) / "locktest"
        d.mkdir(parents=True, exist_ok=True)
        db = d / "locktest.db"
        paths.lock_path(db).write_text(f"{os.getpid()}\n{socket.gethostname()}\n")
        with self.assertRaises(RuntimeError):
            paths.clear_stale_lock(db)  # this very process holds it
        paths.lock_path(db).write_text(f"999999\n{socket.gethostname()}\n")
        self.assertTrue(paths.clear_stale_lock(db))
        self.assertFalse(paths.lock_path(db).exists())
        paths.lock_path(db).write_text("999999\nsome-other-host\n")
        with self.assertRaises(RuntimeError):
            paths.clear_stale_lock(db)  # can't judge a process on another machine
        paths.lock_path(db).unlink()

    def test_agent_tripwire(self):
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), mock.patch("sys.stdin", io.StringIO("")):
            self.assertTrue(paths.in_agent_shell())
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                self.assertEqual(main(["keys", "list"]), 1)
            self.assertIn("analyst's own terminal", err.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertIn(main(["doctor", "--json"]), (0, 1, 3))  # read-only commands still work


class Doctor(unittest.TestCase):
    def test_rows_and_exit_code(self):
        from shepard_osint.doctor import checks
        rows = checks()
        items = {r["item"] for r in rows}
        for expected in ("Python", "Claude Code", "agent rules", "maigret", "PDF renderer", "BRAVE_API_KEY"):
            self.assertIn(expected, items)
        rules = next(r for r in rows if r["item"] == "agent rules")
        self.assertEqual(rules["status"], "ok", rules)  # the repo's deny rules cover the shepard command
        self.assertNotIn("sk-", json.dumps(rows))       # never prints a key


class Workspace(unittest.TestCase):
    def test_workspace_has_rules_skill_and_absolute_mcp_command(self):
        import sys
        from shepard_osint.start import build_workspace
        ws = build_workspace(7.5)
        settings = json.loads((ws / ".claude" / "settings.json").read_text())
        self.assertIn("Bash(shepard *)", settings["permissions"]["deny"])
        self.assertEqual(settings["enabledMcpjsonServers"], ["osint"])
        self.assertTrue((ws / ".claude" / "skills" / "investigate" / "SKILL.md").is_file())
        mcp = json.loads((ws / ".mcp.json").read_text())["mcpServers"]["osint"]
        self.assertEqual(mcp["command"], sys.executable)
        self.assertEqual(mcp["args"][-2:], ["--budget", "7.5"])
        self.assertNotIn("settings.local.json", os.listdir(ws / ".claude"))


class Setup(unittest.TestCase):
    def test_locks_are_fully_hash_pinned(self):
        from shepard_osint.installer import COMPONENTS, LOCKS
        for name, c in COMPONENTS.items():
            if c["kind"] != "venv":
                continue
            text = (LOCKS / c["lock"]).read_text()
            pins = [ln for ln in text.splitlines() if ln and not ln.startswith((" ", "#", "-"))]
            self.assertTrue(pins, name)
            for ln in pins:
                self.assertIn("==", ln, (name, ln))
            self.assertGreaterEqual(text.count("--hash=sha256:"), len(pins), name)

    def test_yes_only_for_named_components(self):
        from shepard_osint.installer import setup
        with mock.patch("shepard_osint.installer.status", return_value="missing"):
            with self.assertRaises(ValueError):
                setup(None, assume_yes=True)


class Demo(unittest.TestCase):
    def test_demo_is_offline_and_fictional(self):
        from shepard_osint import demo
        from shepard_osint.briefing import collect
        from shepard_osint.db import Store
        with mock.patch("shepard_osint.collectors.base.Collector.fetch_public", side_effect=AssertionError("network")):
            db = demo.build()
        s = Store(db)
        try:
            data = collect(s)
        finally:
            s.close()
        self.assertEqual(data["engagement"]["principal_name"], demo.PRINCIPAL)
        self.assertGreater(len(data["findings"]), 8)
        self.assertTrue((db.parent / demo.MARKER).is_file())
        not_demo = db.parent.parent / "not-a-demo"
        not_demo.mkdir(exist_ok=True)
        with self.assertRaises(RuntimeError):
            demo.build(not_demo)  # never deletes a folder it did not create


class Wizard(unittest.TestCase):
    def test_unsigned_template_is_refused(self):
        from shepard_osint import wizard
        d = paths.engagements_root() / "wiz"
        d.mkdir(parents=True, exist_ok=True)
        unsigned = wizard.prepare_consent("assessment-agreement.md", d, "wiz", "Jane Principal", 30, "consent")
        self.assertIn("Jane Principal", unsigned.read_text())
        signed = d / "scan.pdf"
        signed.write_bytes(b"%PDF signed")
        answers = iter([str(unsigned), str(signed)])
        with mock.patch("builtins.input", lambda *_: next(answers)), redirect_stdout(io.StringIO()) as out:
            got = wizard.take_signed(d, unsigned, "consent")
        self.assertIn("unsigned template", out.getvalue())
        self.assertEqual(got.read_bytes(), b"%PDF signed")


class Keys(unittest.TestCase):
    def test_no_credential_store_in_tests_and_unknown_names_rejected(self):
        from shepard_osint import keycmd, keystore
        self.assertIsNone(keystore.backend())
        with self.assertRaises(ValueError):
            keycmd._check("NOT_A_KEY")


if __name__ == "__main__":
    unittest.main()
