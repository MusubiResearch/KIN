import sqlite3
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

import jobs
from tests.agent.test_agent import call


class Jobs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = jobs.Store(self.root / "state")
        self.addCleanup(self.store.close)
        self.file = self.root / "sample.txt"
        self.file.write_text("alpha 42")

    def test_time_validation(self):
        self.assertEqual(jobs.interval("3h"), 10800)
        self.assertEqual(
            jobs.instant("2026-12-26T12:00:00Z"), jobs.instant("2026-12-26T07:00:00-05:00")
        )
        for bad in ("1m", "-20m", "999d", "1;run", "*"):
            with self.assertRaises(ValueError):
                jobs.interval(bad)
        with self.assertRaises(ValueError):
            jobs.instant("2026-01-01T00:00:00")

    def test_schedule_resume_and_coalesce(self):
        self.store.add("test", "guard", period=300, due=301)
        self.store.change("test", "pause")
        apply = Mock(return_value="complete")
        with patch("jobs.time.time", return_value=1345):
            self.assertFalse(self.store.run(execute=apply))
            self.store.change("test", "resume")
            self.store.run(execute=apply)
            self.assertEqual(self.store.listing()[0]["next_utc"], jobs.utc(1501))
            self.assertFalse(self.store.run(execute=apply))
            apply.assert_called_once()
        self.assertEqual(self.store.history("test")[0]["result"], "complete")

    def test_worker_lock_interruption_and_reopen(self):
        self.store.add("task", "brief", due=1)
        self.store.db.execute(
            "insert into runs(name,started,status) values('task',1,'running')"
        )
        self.store.db.commit()
        second = jobs.Store(self.store.root)
        self.addCleanup(second.close)
        with self.store.exclusive(), self.assertRaises(BlockingIOError):
            second.run()
        self.assertEqual(second.history("task")[0]["status"], "interrupted")
        second.run(execute=lambda *_: "ok")
        self.assertEqual(self.store.listing()[0]["state"], "done")
        self.assertFalse(self.store.run())
        self.assertEqual(len(second.history("task")), 2)

    def test_cancel_during_inference(self):
        self.store.add("private", "triage", due=1)

        def cancel(job, active):
            self.assertTrue(active())
            self.store.change("private", "pause")
            self.store.change("private", "resume")
            self.assertFalse(active())
            return "discard me"

        self.store.run(execute=cancel)
        latest = self.store.history("private")[0]
        self.assertEqual(latest["status"], "cancelled")
        self.assertIsNone(latest["result"])
        self.store.change("private", "remove")
        self.assertFalse(self.store.history("private"))

    def test_replacement_blocked_before_model(self):
        self.store.add("item", "brief", path=str(self.file), due=1)
        other = self.root / "other"
        other.write_text("never disclose")
        other.replace(self.file)
        with patch("sandbox.inference") as model:
            self.store.run()
            model.assert_not_called()
        self.assertEqual(self.store.history("item")[0]["result"], "PermissionError")
        self.file.unlink()
        self.file.symlink_to(self.root / "missing")
        with self.assertRaises(ValueError):
            self.store.add("link", "triage", path=str(self.file))

    def test_read_only_session(self):
        self.store.add("item", "brief", path=str(self.file), due=1)
        self.file.write_text("updated 77")
        called = []

        def model(messages, tools):
            self.assertEqual(tools, [])
            self.assertIn("updated 77", str(messages))
            self.assertNotIn(str(self.file), str(messages))
            called.append(True)
            return {"content": "reported 77"}

        with (
            patch("sandbox.inference", return_value=nullcontext(("model", "socket"))),
            patch("jobs.LocalModel", return_value=model),
        ):
            self.store.run()
        self.assertEqual(len(called), 2)
        self.assertEqual(self.store.history("item")[0]["result"], "reported 77")

    def test_failed_gate_and_tool_request(self):
        self.store.add("item", "brief", path=str(self.file), due=1, period=300)
        model = Mock(return_value=call("save_note", text="denied"))
        with (
            patch("sandbox.inference", return_value=nullcontext(("model", "socket"))),
            patch("jobs.LocalModel", return_value=model),
        ):
            with patch("sandbox.decide", return_value={"decision": "deny"}):
                self.store.run()
                model.assert_not_called()
            self.store.run("item")
            model.assert_called_once()
        self.assertEqual(
            [r["status"] for r in self.store.history("item")], ["failed", "failed"]
        )

    def test_invalid_or_duplicate(self):
        for task in ("exec", "custom", "compare"):
            with self.assertRaises(ValueError):
                self.store.add("x", task)
        self.store.add("one", "guard")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.add("one", "guard")
        with self.assertRaises(ValueError):
            self.store.add("two", "guard", path=str(self.file))
        self.assertEqual((self.store.root / "jobs.sqlite3").stat().st_mode & 0o777, 0o600)

    def test_failed_run_redaction_and_retention(self):
        self.store.add("task", "guard", period=300)
        worker = Mock(side_effect=RuntimeError("private data"))
        for _ in range(34):
            self.store.run("task", worker)
        rows = self.store.history("task", 100)
        self.assertEqual(len(rows), 32)
        self.assertNotIn("private data", str(rows))

    def test_console_only_main_no_chat_replay(self):
        from console import Console
        from memory import Library

        self.store.add("one", "guard", due=1)
        self.store.run(execute=lambda *_: "result data")
        library = Library()
        self.addCleanup(library.db.close)
        model = Mock(return_value={"content": "hello"})
        app = Console(library, model)
        with patch("jobs.ROOT", self.store.root):
            self.assertIn("one", app.handle("main", "/jobs"))
            self.assertIn("result data", app.handle("main", "/job one"))
            self.assertNotIn("result data", app.handle("other", "/job one"))
            app.handle("main", "question")
            self.assertNotIn("result data", str(model.call_args))
            app.handle("main", "/revoke")
            self.assertNotIn("result data", app.handle("main", "/job one"))

    def test_guard_facts_separate_from_model_output(self):
        self.store.add("summary", "brief", due=1)
        status = {
            "monitor": "recent heartbeat",
            "watched": 14,
            "open": 0,
            "recent": [{"name": "config", "state": "accepted", "stamp": 1}],
        }

        def model(messages, tools):
            self.assertIn("fingerprint baseline", str(messages))
            return {"content": "example interpretation"}

        with (
            patch("jobs.guard.snapshot", return_value=status),
            patch("sandbox.inference", return_value=nullcontext(("model", "socket"))),
            patch("jobs.LocalModel", return_value=model),
        ):
            self.store.run()
        result = self.store.history("summary")[0]["result"]
        self.assertTrue(result.startswith("Guard scan · 14 files watched · 0 open alerts"))
        self.assertIn("Model interpretation\nexample interpretation", result)
