"""Exercise real GTK widgets on an isolated display, with optional local inference."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from desktop import Desktop, Gio, GLib, Gtk


class Fake:
    def __init__(self, options, callback):
        self.sent = []
        self.closed = False

    def send(self, event):
        self.sent.append(event)

    def close(self):
        self.closed = True


def spin(until, seconds=3):
    limit = time.monotonic() + seconds
    context = GLib.MainContext.default()
    while not until():
        if time.monotonic() > limit:
            raise TimeoutError("UI did not reach expected state")
        context.iteration(False)
        time.sleep(0.005)


def find(w, kind):
    if isinstance(w, kind):
        yield w
    child = w.get_first_child()
    while child:
        yield from find(child, kind)
        child = child.get_next_sibling()


def click(w, text):
    next(b for b in find(w, Gtk.Button) if b.get_label() == text).emit("clicked")


class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = Gtk.Application(
            application_id="org.musubiresearch.Kin.Test", flags=Gio.ApplicationFlags.NON_UNIQUE
        )
        cls.app.register(None)

    def setUp(self):
        self.w = Desktop(self.app, [], Fake)
        self.addCleanup(self.w.close)
        self.addCleanup(setattr, self.w, "exit_confirmed", True)
        self.w.present()
        self.w.receive({"ready": "local", "names": ["main"]})
        self.w.receive({"thread": "main", "history": [], "active": True})
        self.assertTrue(self.w.ready())

    def test_skill_suggestion_is_host_only(self):
        w = self.w
        w.command("quality")
        w.receive(
            {
                "thread": "main",
                "reply": "Inspect skill",
                "history": [["quality", "Inspect skill"]],
            }
        )
        self.assertNotIn("Inspect skill", [b.get_label() for b in find(w, Gtk.Button)])
        w.command("quality")
        w.receive(
            {
                "thread": "main",
                "active": True,
                "suggestion": {"name": "metrics", "text": "Measure quality"},
            }
        )
        click(w, "Inspect skill")
        self.assertEqual(w.backend.sent[-1], {"thread": "main", "prompt": "/skill metrics"})
        self.assertNotIn("Inspect skill", [b.get_label() for b in find(w, Gtk.Button)])

    def test_cancel_clear_or_quit(self):
        w = self.w
        before = w.backend.sent.copy()
        for phrase, title in [("/clear main", "Clear thread"), ("draft", "Quit KIN")]:
            w.prompt.set_text(phrase)
            if phrase.startswith("/"):
                w.submit()
            else:
                w.close()
            dialog = next(t for t in Gtk.Window.list_toplevels() if t.get_title() == title)
            dialog.close()
            self.assertEqual(before, w.backend.sent)
            self.assertFalse(w.backend.closed)

    def test_pending_and_drafts(self):
        w = self.w
        w.prompt.set_text("research")
        w.send.emit("clicked")
        self.assertEqual(w.backend.sent[-1], {"thread": "main", "prompt": "research"})
        w.switch("other")
        w.prompt.set_text("draft")
        w.receive(
            {
                "thread": "main",
                "history": [["research", "private answer"]],
                "reply": "private answer",
            }
        )
        self.assertTrue(w.threads["main"]["unread"])
        self.assertNotIn("private answer", [x.get_text() for x in find(w, Gtk.Label)])
        w.receive({"thread": "other", "history": []})
        w.switch("main")
        self.assertFalse(w.threads["main"]["unread"])
        self.assertIn("private answer", [x.get_text() for x in find(w, Gtk.Label)])
        w.switch("other")
        self.assertEqual(w.prompt.get_text(), "draft")

    def test_review_requires_exact_confirmation(self):
        w = self.w
        w.command("remember")
        event = {"thread": "main", "review": "check", "persistent": False, "nonce": "challenge"}
        for attempt in ("SAVEextra", "save", "SAVE"):
            w.receive(event)
            box = next(find(w.review, Gtk.Entry))
            box.set_text(attempt)
            click(w.review, "Save once")
            self.assertEqual(
                w.backend.sent[-1],
                {"approve": "challenge"} if attempt == "SAVE" else {"deny": True},
            )
            self.assertIsNone(w.review)

    def test_review_dismissal_expiry_mismatch(self):
        w = self.w
        w.command("remember")
        event = {"thread": "main", "review": "x" * 512, "persistent": True, "nonce": "unused"}
        w.receive(dict(event, thread="other"))
        self.assertEqual(w.backend.sent[-1], {"deny": True})
        w.receive(event)
        w.review.close()
        self.assertIsNone(w.review)
        self.assertEqual(w.backend.sent[-1], {"deny": True})
        w.receive(event)
        with patch("desktop.time.monotonic", return_value=time.monotonic() + 70):
            next(find(w.review, Gtk.Entry)).set_text("SAVE")
            click(w.review, "Save once")
        self.assertEqual(w.backend.sent[-1], {"deny": True})

    def test_security_activity(self):
        self.w.command("/audit")
        self.w.receive({"thread": "main", "reply": "audit"})
        click(self.w, "Model safety")
        self.assertEqual(self.w.backend.sent[-1], {"thread": "main", "prompt": "/security"})

    def test_guard_incidents(self):
        w = self.w
        w.receive(
            {"guard": {"monitor": "recent heartbeat", "open": 3, "urgent": 2, "watched": 10}}
        )
        self.assertIn("2 urgent", w.health.get_text())
        w.guard.emit("clicked")
        w.receive({"thread": "main", "reply": "Guard"})
        click(w, "Incidents")
        self.assertEqual(w.backend.sent[-1], {"thread": "main", "prompt": "/incidents"})
        w.receive({"thread": "main", "reply": "Guard incidents"})
        click(w, "Investigate")
        self.assertEqual(w.backend.sent[-1], {"thread": "main", "prompt": "/investigate"})

    def test_guard_does_not_enable_actions(self):
        w = self.w
        w.guard.emit("clicked")
        w.receive({"guard": {"monitor": "recent heartbeat", "open": 1, "watched": 11}})
        self.assertIn("1 open", w.health.get_text())
        self.assertFalse(w.send.get_sensitive())
        self.assertEqual(w.backend.sent[-1], {"thread": "main", "prompt": "/alerts"})
        w.receive({"thread": "main", "reply": "Guard"})
        click(w, "Triage alerts")
        self.assertEqual(w.backend.sent[-1]["prompt"], "/run triage integrity")

    def test_thread_creation_and_offline(self):
        w = self.w
        w.new.emit("clicked")
        win = next(t for t in Gtk.Window.list_toplevels() if t.get_title() == "New thread")
        entry = next(find(win, Gtk.Entry))
        entry.set_text("../bad")
        click(win, "Create")
        self.assertEqual(w.current, "main")
        entry.set_text("work")
        click(win, "Create")
        self.assertEqual(w.current, "work")
        w.receive({"offline": True})
        w.submit()
        self.assertFalse(w.ready())


def exercise_workspace(app):
    from tests.agent.test_workspace import CODE, TEST

    with tempfile.TemporaryDirectory(prefix="kin-fixture-") as root:
        source = Path(root) / "mathops.py"
        source.write_text(CODE)
        (Path(root) / "test_mathops.py").write_text(TEST)
        w = Desktop(app, ["--workspace=" + root, "--allow-edits", "--allow-tests"])

        def request(text):
            w.prompt.set_text(text)
            w.send.emit("clicked")
            spin(w.ready, 120)
            return w.thread("main")["status"]

        try:
            w.present()
            spin(lambda: w.ready() and w.thread("main")["loaded"], 60)
            assert "mathops.py" in request("/files")
            assert "AssertionError" in request("/test")
            request("Use read_file on mathops.py. What operation does plus perform?")
            request("Use stage_edit on mathops.py with old a-b and new a+b. Stage it now.")
            diff = request("/diff")
            assert "+    return a+b" in diff and source.read_text() == CODE
            assert "Ran 1 test" in request("/test") and "exited 0" in w.thread("main")["status"]
            assert source.read_text() == CODE
            assert request("/apply " + diff.split()[-1]) == "Applied mathops.py"
            assert source.read_text() == CODE.replace("a-b", "a+b")
            assert "approved_once" in request("/audit")
            print(
                "Fixture verified · failing test, model edit, passing draft, approved file and audit",
                flush=True,
            )
        finally:
            w.exit_confirmed = True
            w.close()


if __name__ == "__main__":
    if not os.environ.get("KIN_LIVE_DESKTOP"):
        unittest.main()
    else:
        app = Gtk.Application(
            application_id="org.musubiresearch.Kin.Test", flags=Gio.ApplicationFlags.NON_UNIQUE
        )
        app.register(None)
        if os.environ["KIN_LIVE_DESKTOP"] == "workspace":
            exercise_workspace(app)
            raise SystemExit(0)
        w = Desktop(app, ["--read-only"])
        try:
            w.present()
            spin(lambda: w.ready() and w.thread("main")["loaded"], 60)
            w.guard.emit("clicked")
            spin(w.ready)
            assert "watched" in w.thread("main")["status"]
            print(w.model, w.thread("main")["status"].splitlines()[0], flush=True)
            w.command("/plan brief demo What is the validation accuracy?")
            spin(w.ready)
            assert "/resume" in w.thread("main")["status"]
            if os.environ["KIN_LIVE_DESKTOP"] == "inference":
                click(w, "Run remaining")
                spin(w.ready, 240)
                assert "87" in w.thread("main")["history"][-1][1]
                print("Report answer verified", flush=True)
            w.command("/audit")
            spin(w.ready)
            assert "read_report" in w.thread("main")["status"]
            w.command("/revoke")
            spin(w.ready)
            assert not w.thread("main")["active"]
            print("Session revoked", flush=True)
        finally:
            w.exit_confirmed = True
            w.close()
        assert w.backend.process.poll() is not None
