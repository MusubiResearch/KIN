import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from console import Console, snapshots
from memory import Library
from tests.agent.test_agent import call, scripted


class Threads(unittest.TestCase):
    def test_resume_only_own_thread(self):
        with tempfile.TemporaryDirectory() as root:
            first = Library(root)
            app = Console(
                first, scripted(call("save_note", text="blue"), {"content": "done"}), True
            )
            app.approve = lambda name, text: name == "main" and text == "blue"
            app.handle("main", "remember")
            session = app.agent("main").identity.session
            app.agent("main").revoke()
            first.db.close()
            new = Library(root)
            self.addCleanup(new.db.close)
            self.assertEqual(first.profile, new.profile)
            seen = []

            def model(messages, tools):
                seen.append(str(messages))
                return {"content": "OK"}

            resumed = Console(new, model, True, True)
            self.assertNotEqual(session, resumed.agent("main").identity.session)
            self.assertFalse(resumed.agent("main").grants.review_notes)
            resumed.handle("other", "hello")
            resumed.handle("main", "hello")
            self.assertNotIn("blue", seen[0])
            self.assertNotIn("remember", seen[0])
            self.assertIn("blue", seen[1])
            self.assertIn("remember", seen[1])
            self.assertIn("approved_once", resumed.handle("main", "/audit"))
            self.assertEqual(os.stat(Path(root) / "threads.sqlite3").st_mode & 0o777, 0o600)

    def test_report_snapshot_scoped_to_main(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "example"
            path.write_text("alpha")
            reports = snapshots([f"scan={path}"])
            path.write_text("beta")
            lib = Library()
            self.addCleanup(lib.db.close)
            app = Console(lib, scripted(), reports=reports)
            fn = call("read_report", id="scan")["tool_calls"][0]["function"]
            self.assertEqual(app.agent("main")._dispatch(fn), {"untrusted_report": "alpha"})
            self.assertEqual(app.agent("other")._dispatch(fn), {"denied": True})
            link = Path(root) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                snapshots([f"scan={link}"])
            path.write_text("a" * 2049)
            with self.assertRaises(ValueError):
                snapshots([f"scan={path}"])

    def test_invalid_storage(self):
        with tempfile.TemporaryDirectory() as root:
            dest = Path(root) / "threads.sqlite3"
            dest.symlink_to(Path(root) / "missing")
            with self.assertRaises(OSError):
                Library(root)
            dest.unlink()
            os.chmod(root, 0o755)
            with self.assertRaises(PermissionError):
                Library(root)

    def test_forget_and_clear(self):
        lib = Library()
        self.addCleanup(lib.db.close)
        lib.append("main", "note", "private")
        lib.append("second", "note", "second")
        app = Console(lib, scripted())
        app.handle("main", "/forget 2")
        self.assertEqual(app.agent("main").notes, ("private",))
        app.handle("main", "/forget 1")
        self.assertFalse(app.agent("main").active)
        app.handle("main", "/renew")
        self.assertFalse(app.agent("main").notes)
        app.handle("main", "/clear main")
        self.assertNotIn("main", lib.names())
        self.assertEqual(app.agent("second").notes, ("second",))

    def test_review_challenge_and_cross_thread(self):
        lib = Library()
        self.addCleanup(lib.db.close)
        app = Console(lib, scripted(call("save_note", text="note")))
        with (
            patch("console.receive", return_value={"approve": "old"}),
            patch("console.send") as send,
        ):
            app.handle("main", "test")
            self.assertEqual(send.call_args.kwargs["thread"], "main")
            self.assertEqual(lib.entries("main", "note"), [])
        with self.assertRaises(ValueError):
            app.handle("../other", "test")
