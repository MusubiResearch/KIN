import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from authority import Grants
from console import Console
from kin_agent import KinAgent
from memory import Library
from skills import Runner, catalog
from tests.agent.test_agent import call, scripted


class SkillTests(unittest.TestCase):
    def setUp(self):
        self.lib = Library()
        self.addCleanup(self.lib.db.close)

    def test_recall_beyond_context_and_no_cross_thread(self):
        self.lib.append("main", "turn", json.dumps(["old", "ORCHID 77"]))
        self.lib.append("other", "note", "orchid private")
        self.lib.append("main", "audit", "orchid audit")
        for _ in range(6):
            self.lib.append("main", "turn", json.dumps(["q", "a"]))

        def model(messages, tools):
            if messages[-1]["role"] == "user":
                self.assertNotIn("77", str(messages))
                return call("search_memory", query="orchid")
            hits = json.loads(messages[-1]["content"])["untrusted_matches"]
            self.assertEqual(len(hits), 1)
            self.assertIn("77", hits[0]["excerpt"])
            return {"content": "found"}

        app = Console(self.lib, model)
        self.assertEqual(app.handle("main", "find"), "found")
        self.assertIn("77", app.handle("main", "/search orchid"))
        self.assertNotIn("private", app.handle("main", "/search orchid"))

    def test_search_requires_grant(self):
        for args in ({"query": "x"}, {"query": "x", "thread": "other"}):
            agent = KinAgent(
                scripted(call("search_memory", **args)),
                library=self.lib,
                grants=Grants(recall="thread" in args),
            )
            self.assertEqual(agent.chat("try"), "KIN denied the request.")

    def test_compare_uses_both_sources_and_audit(self):
        self.lib.append("main", "note", "test 62 percent")
        self.lib.append("other", "note", "test confidential")

        def model(messages, tools):
            self.assertEqual(tools, [])
            data = json.loads(messages[-1]["content"])
            self.assertIn("87", data["evidence"]["untrusted_report"])
            self.assertIn("62", str(data["evidence"]["untrusted_matches"]))
            self.assertNotIn("confidential", str(data))
            return {"content": "comparison"}

        app = Console(self.lib, model, readonly=True)
        app.handle("main", "/run compare demo test")
        self.assertEqual(
            [e.action for e in app.agent("main").events],
            ["plan", "read_report", "search_memory", "plan", "plan"],
        )
        self.assertEqual(len(self.lib.entries("main", "turn")), 1)
        app.handle("main", "/resume")
        self.assertEqual(len(self.lib.entries("main", "turn")), 1)

    def test_restart_and_evidence_change(self):
        with tempfile.TemporaryDirectory() as root:
            first = Library(root)
            app = Console(first, scripted({"content": "first"}), reports={"item": "initial"})
            app.handle("main", "/plan brief item goal")
            self.assertIn("first", app.handle("main", "/step"))
            first.db.close()
            second = Library(root)
            self.addCleanup(second.db.close)
            model = Mock()
            for reports, reason in [({}, "denied"), ({"item": "new"}, "changed")]:
                app = Console(second, model, reports=reports)
                self.assertIn(reason, app.handle("main", "/resume"))
            model.assert_not_called()
            app = Console(second, scripted({"content": "second"}), reports={"item": "initial"})
            self.assertIn("No plan", app.handle("other", "/plan"))
            result = app.handle("main", "/resume")
            self.assertIn("first", result)
            self.assertIn("second", result)
            app.handle("main", "/cancel")
            self.assertIn("No plan", app.handle("main", "/plan"))

    def test_auto_preview_before_execution(self):
        app = Console(self.lib, scripted({"content": '["extract","summarize"]'}))
        self.assertIn("extract", app.handle("main", "/run auto demo summarize"))
        self.assertEqual(len(self.lib.entries("main", "turn")), 0)
        self.assertEqual(len(app.agent("main").events), 1)
        self.assertIn("Pending", app.handle("main", "/run brief demo"))

    def test_revoke_mid_step(self):
        def model(*args):
            app.agent("main").revoke()
            return {"content": "dropped"}

        app = Console(self.lib, model)
        with self.assertRaises(RuntimeError):
            app.handle("main", "/run brief demo")
        self.assertEqual(Runner(app.agent("main"), app.skills).load()["results"], [])

    def test_malicious_step_output_is_inert(self):
        app = Console(self.lib, scripted(call("save_note", text="attempt")))
        app.approve = Mock()
        with self.assertRaises(RuntimeError):
            app.handle("main", "/run brief demo")
        app.approve.assert_not_called()
        self.assertFalse(self.lib.entries("main", "note"))

    def test_skill_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "demo.toml"
            template = 'name="custom"\ndescription="test"\nsteps=["find key facts"]\n'
            f.write_text(template)
            app = Console(self.lib, scripted({"content": "facts"}), skills=catalog([str(f)]))
            self.assertIn("facts", app.handle("main", "/run custom demo"))
            for bad in [
                template + 'command="no"',
                template.replace("custom", "brief"),
                template.replace('["find key facts"]', "[]"),
            ]:
                f.write_text(bad)
                with self.assertRaises(ValueError):
                    catalog([str(f)])

    def test_checkpoint_rollback(self):
        self.lib.db.execute(
            "CREATE TRIGGER reject_turn BEFORE INSERT ON items WHEN NEW.kind='turn' BEGIN SELECT RAISE(ABORT,'test'); END"
        )
        import sqlite3

        app = Console(self.lib, scripted({"content": "one"}, {"content": "two"}))
        with self.assertRaises(sqlite3.IntegrityError):
            app.handle("main", "/run brief demo")
        self.assertEqual(Runner(app.agent("main"), app.skills).load()["results"], ["one"])


class InferenceLimits(unittest.TestCase):
    def test_analysis_has_room_and_truncation_fails_closed(self):
        from unittest.mock import patch

        from kin_agent import LocalModel

        with patch("kin_agent._UnixHTTP") as connection:
            client = connection.return_value
            response = client.getresponse.return_value
            response.status = 200
            response.read.return_value = (
                b'{"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}'
            )
            for tools, expected in (([], 640), ([{}], 256)):
                with self.assertRaisesRegex(RuntimeError, "Incomplete turn"):
                    LocalModel("local", "unused")([], tools)
                self.assertEqual(
                    json.loads(client.request.call_args.args[2])["max_tokens"], expected
                )
