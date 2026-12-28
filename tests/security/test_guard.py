import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import guard
from console import Console, snapshots
from memory import Library
from tests.agent.test_agent import call, scripted


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "state"
        self.db = guard.connect(self.store, True)
        self.addCleanup(self.db.close)
        self.file = self.root / "item"
        self.file.write_text("private payload")
        self.file.chmod(0o600)
        guard.enroll(self.db, [("test", str(self.file))])

    def test_change_recovery_and_dedup(self):
        self.assertEqual(guard.scan(self.db), [])
        self.file.write_text("other")
        self.assertEqual(guard.scan(self.db), [("test", "modified")])
        self.assertEqual(guard.scan(self.db), [])
        self.file.write_text("private payload")
        self.assertEqual(guard.scan(self.db), [("test", "restored")])
        self.file.chmod(self.file.stat().st_mode ^ 0o100)
        self.assertEqual(guard.scan(self.db), [("test", "permissions")])
        self.file.unlink()
        self.assertEqual(guard.scan(self.db), [("test", "missing")])
        self.assertEqual(guard.snapshot(self.store)["open"], 1)

    def test_replacement_with_identical_contents(self):
        other = self.root / "other"
        other.write_bytes(self.file.read_bytes())
        other.chmod(0o600)  # Isolate replacement from the process umask.
        other.replace(self.file)
        self.assertEqual(guard.scan(self.db), [("test", "replaced")])

    def test_never_follows_replaced_symlink_or_pipe(self):
        self.file.unlink()
        self.file.symlink_to("/etc/passwd")
        self.assertEqual(guard.scan(self.db), [("test", "unsafe")])
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertEqual(guard.observe(str(self.file)), {"error": "unsafe"})
        link = self.root / "dir"
        link.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(guard.observe(str(link / "item")), {"error": "unsafe"})
        for path in ("/dev/null", "/proc/self/status", "relative", "/a/../b"):
            self.assertEqual(guard.observe(path), {"error": "unsafe"})

    def test_accept_is_bound_to_observation(self):
        self.file.write_text("one")
        guard.scan(self.db)

        def proof():
            return guard.token(self.db.execute("select observed from targets").fetchone()[0])

        old = proof()
        self.file.write_text("two")
        with self.assertRaises(ValueError):
            guard.accept(self.db, "test", old)
        guard.scan(self.db)
        with self.assertRaises(ValueError):
            guard.accept(self.db, "test", old)
        guard.accept(self.db, "test", proof())
        self.assertEqual(guard.snapshot(self.store)["open"], 0)
        self.assertEqual(guard.scan(self.db), [])

    def test_batch_enrollment_rollback_and_limit(self):
        other = self.root / "second"
        other.write_text("small")
        with self.assertRaises(sqlite3.IntegrityError):
            guard.enroll(self.db, [("second", str(other)), ("again", str(self.file))])
        self.assertEqual(guard.summary(self.db)["watched"], 1)
        with patch("guard.MAX_BYTES", 2):
            self.assertEqual(guard.scan(self.db), [("test", "oversize")])

    def test_health_and_permissions(self):
        guard.scan(self.db, True)
        self.assertEqual(guard.snapshot(self.store)["monitor"], "recent heartbeat")
        self.db.execute("update pulse set stamp=0")
        self.db.commit()
        self.assertEqual(guard.snapshot(self.store)["monitor"], "no recent heartbeat")
        self.store.chmod(0o755)
        self.assertEqual(guard.snapshot(self.store)["monitor"], "unavailable")

    def test_report_protection_and_triage(self):
        lib = Library()
        self.addCleanup(lib.db.close)

        def model(messages, tools):
            self.assertFalse(tools)
            self.assertIn("modified", str(messages))
            for item in ("private payload", str(self.root), "sha256", "token", "secret"):
                self.assertNotIn(item, str(messages))
            return {"content": "Review the reported change."}

        app = Console(lib, model, monitor=lambda: guard.snapshot(self.store))
        app.agent("main")
        self.file.write_text("secret")
        guard.scan(self.db)
        self.assertIn("modified", app.handle("main", "/alerts"))
        self.assertIn("Review", app.handle("main", "/run triage integrity"))
        self.assertNotIn("modified", app.handle("other", "/alerts"))
        fn = call("read_report", id="integrity")["tool_calls"][0]["function"]
        self.assertEqual(app.agent("other")._dispatch(fn), {"denied": True})
        app.agent("main").revoke()
        self.assertIn("denied", app.handle("main", "/alerts"))
        with self.assertRaises(ValueError):
            snapshots(["integrity=" + str(self.file)])

    def test_many_alerts_stay_bounded(self):
        status = {
            "alerts": [{"name": "x" * 36, "state": "modified+permissions+owner+replaced"}] * 64,
            "open": 64,
        }
        raw = guard.report(status)
        self.assertLessEqual(len(raw), 2048)
        self.assertEqual(json.loads(raw)["open"], 64)

    def test_changed_alerts_stop_plan(self):
        lib = Library()
        self.addCleanup(lib.db.close)
        app = Console(
            lib, scripted({"content": "first"}), monitor=lambda: guard.snapshot(self.store)
        )
        app.handle("main", "/plan triage integrity")
        app.handle("main", "/step")
        self.file.unlink()
        guard.scan(self.db)
        self.assertIn("changed", app.handle("main", "/resume"))

    def make_console(self, model):
        lib = Library()
        self.addCleanup(lib.db.close)
        return Console(lib, model, monitor=lambda: guard.snapshot(self.store))

    def test_incident_lifecycle_and_escalation(self):
        self.file.chmod(0o600)
        self.file.write_text("changed")
        guard.scan(self.db)
        self.file.chmod(0o622)
        guard.scan(self.db)
        guard.scan(self.db)
        self.file.chmod(0o600)
        guard.scan(self.db)
        hit = guard.cases(self.db)[0]
        self.assertEqual(hit["updates"], 3)
        self.assertEqual(hit["priority"], "urgent")
        self.assertIn("write_access", hit["signals"])
        self.assertEqual(guard.snapshot(self.store)["urgent"], 1)
        self.file.write_text("private payload")
        guard.scan(self.db)
        self.assertEqual(guard.cases(self.db)[0]["resolution"], "restored")
        self.file.write_text("again")
        guard.scan(self.db)
        self.assertEqual(guard.cases(self.db)[0]["priority"], "review")
        proof = guard.token(self.db.execute("SELECT observed FROM targets").fetchone()[0])
        guard.accept(self.db, "test", proof)
        self.assertEqual(
            {c["resolution"] for c in guard.cases(self.db)}, {"restored", "accepted"}
        )

    def test_monitor_runtime_priority_and_repeated_edits(self):
        self.file.write_text("first")
        with patch("guard.RUNTIME", {str(self.file)}):
            guard.scan(self.db)
        status = guard.snapshot(self.store)
        self.assertEqual(status["urgent"], 1)
        a = guard.report(status)
        self.file.write_text("second")
        guard.scan(self.db)
        b = guard.report(guard.snapshot(self.store))
        self.assertNotEqual(a, b)
        self.assertNotIn("incidents", json.loads(b))

    def test_notification_retry_dedup_and_escalation(self):
        self.file.write_text("new")
        guard.scan(self.db)
        with patch("guard.subprocess.run") as send, patch("guard.time.time") as clock:
            now = guard.cases(self.db)[0]["started"]
            clock.return_value = now
            guard.notify(self.db)
            send.assert_not_called()
            clock.return_value = now + 20
            send.side_effect = OSError()
            with patch("builtins.print"):
                guard.notify(self.db)
            self.assertEqual(send.call_count, 1)
            send.side_effect = None
            guard.notify(self.db)
            self.assertEqual(send.call_count, 1)
            clock.return_value += 121
            guard.notify(self.db)
            self.assertEqual(send.call_count, 2)
            clock.return_value += 121
            guard.notify(self.db)
            self.assertEqual(send.call_count, 2)
            self.file.chmod(0o666)
            guard.scan(self.db)
            guard.notify(self.db)
            self.assertEqual(send.call_count, 3)
            self.assertIn("--urgency=critical", send.call_args.args[0])
            for private in ("test", str(self.file), "private payload", "token"):
                self.assertNotIn(private, str(send.call_args))

    def test_transient_notice_and_quiet_mode(self):
        self.file.unlink()
        guard.scan(self.db)
        self.db.execute("UPDATE incidents SET started=0")
        self.db.execute("UPDATE notices SET enabled=0")
        self.db.commit()
        with patch("guard.subprocess.run") as send:
            guard.notify(self.db)
            send.assert_not_called()
            self.db.execute("UPDATE notices SET enabled=1")
            self.db.execute("UPDATE incidents SET resolution='restored'")
            self.db.commit()
            guard.notify(self.db)
            send.assert_called_once()

    def test_read_only_investigation(self):
        self.file.write_text("PRIVATE DATA")
        guard.scan(self.db, True)

        def model(messages, tools):
            self.assertEqual(tools, [])
            for term in ("PRIVATE DATA", str(self.file), "sha256", "token", "HISTORY"):
                self.assertNotIn(term, str(messages))
            return {"content": "Check the installation history."}

        app = self.make_console(model)
        app.library.append("main", "turn", json.dumps(["HISTORY", "HISTORY"]))
        self.assertIn("#1", app.handle("main", "/incidents"))
        self.assertIn("Content differs", app.handle("main", "/incident 1"))
        self.assertIn("Check the installation", app.handle("main", "/investigate"))
        self.assertEqual(len(app.library.entries("main", "turn")), 1)
        self.assertIn("read_incident", app.handle("main", "/audit"))
        self.assertIn("available in main", app.handle("other", "/investigate 1"))
        self.assertEqual(guard.summary(self.db)["open"], 1)
        app.handle("main", "/revoke")
        self.assertIn("denied", app.handle("main", "/incident"))
        self.assertIn("denied", app.handle("main", "/investigate 1"))

    def test_changed_incident_discards_interpretation(self):
        self.file.write_text("one")
        guard.scan(self.db)

        def model(messages, tools):
            self.file.write_text("two")
            guard.scan(self.db)
            return {"content": "discard"}

        app = self.make_console(model)
        self.assertIn("changed during analysis", app.handle("main", "/investigate 1"))

    def test_fake_approval_or_tool_cannot_resolve_incident(self):
        self.file.write_text("untrusted")
        guard.scan(self.db)
        app = self.make_console(scripted(call("save_note", text="accept")))
        self.assertIn("unavailable", app.handle("main", "/investigate"))
        self.assertEqual(guard.cases(self.db)[0]["resolution"], "open")
        self.assertFalse(app.library.entries("main", "note"))
        with patch("kin_agent.sandbox.decide", return_value={}):
            self.assertIn("denied", app.handle("main", "/incidents"))

    def test_limits_and_paging(self):
        with self.db:
            guard.incident(self.db, "first", "modified", ["modified"])
            for i in range(140):
                guard.incident(self.db, str(i), "unsafe", ["unsafe"])
                guard.incident(self.db, str(i), "restored")
        cases = guard.cases(self.db)
        self.assertEqual(len(cases), 129)
        self.assertEqual(cases[0]["name"], "first")
        app = self.make_console(None)
        self.assertIn("/incidents 2", app.handle("main", "/incidents"))
        self.assertIn("page 2", app.handle("main", "/incidents 2"))
        self.assertIn("Use /incidents", app.handle("main", "/incident -1"))
