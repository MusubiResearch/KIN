import json
import tempfile
import unittest
from unittest.mock import patch

from console import Console
from memory import Library
from tests.agent.test_agent import call, scripted

DRAFT = {
    "content": json.dumps({"description": "Measure quality", "steps": ["Read the metric"]})
}


class LearningTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = root.name
        self.app = self.open()
        self.app.handle("main", "/run brief demo PRIVATE_GOAL")

    def open(self, readonly=False):
        lib = Library(self.root)
        self.addCleanup(lib.db.close)

        def model(messages, tools):
            self.assertEqual(tools, [])
            if "reusable" in messages[0]["content"]:
                for private in ("PRIVATE_GOAL", "PRIVATE_RESULT", "87 percent"):
                    self.assertNotIn(private, str(messages))
                return DRAFT
            return {"content": "PRIVATE_RESULT"}

        return Console(lib, model, True, readonly)

    def preview(self, cmd="/learn metrics", app=None):
        reply = (app or self.app).handle("main", cmd)
        self.assertIn("/adopt ", reply)
        return "/adopt " + reply.split()[-1]

    def test_restart_scope_and_versions(self):
        confirm = self.preview()
        self.assertNotIn("metrics", self.app.handle("main", "/skills"))
        self.assertIn("Invalid", self.app.handle("other", confirm))
        self.assertIn("saved", self.app.handle("main", confirm))
        self.assertIn("Invalid", self.app.handle("main", confirm))
        self.app = self.open()

        def run(cmd):
            return self.app.handle("main", cmd)

        self.assertNotIn("metrics", self.app.handle("other", "/skills"))
        self.assertIn("outside scope", run("/run metrics missing"))
        self.assertIn("Read the metric", run("/run metrics demo"))
        self.assertIn("saved", run(self.preview("/refine metrics Check sample size")))
        self.assertIn("2. Check sample size", run("/skill metrics"))
        run(self.preview("/refine metrics #2 Verify units"))
        self.assertIn("2. Verify units", run("/skill metrics"))
        run(self.preview("/rollback metrics"))
        self.assertIn("2. Check sample size", run("/skill metrics"))
        self.assertNotIn("Check sample size", run("/search sample"))
        run(self.preview("/unlearn metrics"))
        self.assertIn("Unknown", run("/skill metrics"))

    def test_expiry_renewal_and_read_only(self):
        confirm = self.preview()
        with patch(
            "learning.time.monotonic",
            return_value=self.app.agent("main").skill_review.expires + 1,
        ):
            self.assertIn("expired", self.app.handle("main", confirm))
        confirm = self.preview()
        self.app.handle("main", "/renew")
        self.assertIn("Invalid", self.app.handle("main", confirm))
        self.assertIn("disabled", self.open(True).handle("main", "/learn a"))
        self.assertFalse(self.app.library.entries("main", "skills"))

    def test_stale_approval_and_concurrent_clear(self):
        second = self.open()
        stale = self.preview()
        second.handle("main", self.preview("/learn other", second))
        self.assertIn("changed", self.app.handle("main", stale))
        stale = self.preview()
        second.handle("main", "/clear main")
        self.assertIn("changed", self.app.handle("main", stale))
        self.assertFalse(self.app.library.entries("main", "skills"))

    def test_model_cannot_commit_or_bypass_gate(self):
        confirm = self.preview()
        agent = self.app.agent("main")
        req = call("store_skill", digest=agent.skill_review.fingerprint)["tool_calls"][0][
            "function"
        ]
        self.assertTrue(agent._dispatch(req)["denied"])
        with patch("learning.sandbox.decide", return_value={"session": agent.identity.session}):
            self.assertIn("denied", self.app.handle("main", confirm))
        self.assertFalse(self.app.library.entries("main", "skills"))

    def test_invalid_proposals_and_incomplete_plan(self):
        run = self.app.handle
        self.assertIn("reserved", run("main", "/learn brief"))
        for bad in (
            call("save_note", text="a"),
            {"content": '{"description":"a","steps":["b"],"shell":"x"}'},
        ):
            self.app.agent("main")._model = scripted(bad)
            with self.assertRaises((ValueError, RuntimeError)):
                run("main", "/learn metrics")
            self.assertIsNone(self.app.agent("main").skill_review)
        run("main", "/plan brief demo")
        self.assertIn("Complete", run("main", "/learn metrics"))

    def test_solve_learns_only_on_confirmation_then_reuses(self):
        agent = self.app.agent("main")
        agent._model = scripted(
            {"content": '["Extract figures","Check sources"]'},
            {"content": "One"},
            {"content": "Two"},
            DRAFT,
        )
        run = self.app.handle
        self.assertIn("New plan", run("main", "/solve demo check accuracy and limitations"))
        self.assertNotIn("/adopt", run("main", "/step"))
        reply = run("main", "/resume")
        self.assertIn("Keywords · accuracy, limitations", reply)
        self.assertNotIn("measure-quality", run("main", "/skills"))
        self.assertIn("saved", run("main", "/adopt " + reply.split()[-1]))
        app = self.open(True)
        self.assertIn("measure-quality", app.handle("main", "/suggest accuracy"))
        self.assertNotIn("measure-quality", app.handle("other", "/suggest accuracy"))
        self.assertIn("outside scope", app.handle("main", "/solve missing check accuracy"))
        result = app.handle("main", "/solve demo How accurate are our accuracy figures?")
        self.assertIn("Using measure-quality v1", result)
        self.assertIn("Read the metric", result)
        self.assertEqual([e.action for e in app.agent("main").events], ["plan"])
        self.assertNotIn("/adopt", app.handle("main", "/resume"))

    def test_draft_failure_preserves_completed_analysis(self):
        agent = self.app.agent("main")
        agent._model = scripted(
            {"content": '["Extract","Review"]'},
            {"content": "One"},
            {"content": "Two"},
            call("read_report", id="demo"),
        )
        self.app.handle("main", "/solve demo quality")
        result = self.app.handle("main", "/resume")
        self.assertIn("Two", result)
        self.assertIn("unavailable", result)
        self.assertIsNone(agent.skill_review)
        self.assertIn("Two", self.app.handle("main", "/plan"))

    def test_skip_draft_readonly_and_dismiss(self):
        confirm = self.preview()
        self.app.handle("main", "/dismiss")
        self.assertIn("Invalid", self.app.handle("main", confirm))
        app = self.open(True)
        agent = app.agent("main")
        agent._model = scripted(
            {"content": '["Extract","Review"]'}, {"content": "One"}, {"content": "Two"}
        )
        app.handle("main", "/solve demo quality")
        self.assertIn("Two", app.handle("main", "/resume"))
        self.assertIsNone(agent.skill_review)

    def test_chat_suggestions_only_from_prompt_and_not_history(self):
        self.app.handle("main", self.preview())

        def model(messages, tools):
            self.assertNotIn("Read the metric", str(messages))
            return {"content": "metrics"}

        self.app.agent("main")._model = model

        def send_chat(prompt):
            with (
                patch(
                    "console.receive",
                    side_effect=[{"thread": "main", "prompt": prompt}, EOFError()],
                ),
                patch("console.send") as output,
                self.assertRaises(EOFError),
            ):
                self.app.serve()
            return output.call_args.kwargs

        self.assertIsNone(send_chat("hello")["suggestion"])
        out = send_chat("Can you measure quality?")
        self.assertEqual(out["suggestion"]["name"], "metrics")
        self.assertNotIn("/skill", str(out["history"]))
        self.assertIsNone(send_chat("/audit")["suggestion"])
        self.app.handle("main", "/revoke")
        self.assertIsNone(send_chat("metrics")["suggestion"])

    def test_ties_and_shadowed_names(self):
        import learning

        self.app.handle("main", self.preview())
        self.app.handle("main", self.preview("/learn second"))
        agent = self.app.agent("main")
        self.assertIsNone(learning.suggest(agent, {}, "measure quality"))
        self.assertIsNone(learning.suggest(agent, {}, "metric"))
        self.assertIsNone(learning.suggest(agent, {"metrics": True}, "metrics"))
        self.assertIsNone(learning.suggest(agent, {}, "review the report"))
        self.assertEqual(learning.suggest(agent, {}, "metrics")["name"], "metrics")
