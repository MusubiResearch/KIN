import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sandbox
from console import Console
from memory import Library
from tests.agent.test_agent import call, scripted
from workspace import Workspace

CODE = """def plus(a,b):
    return a-b
"""
TEST = """import unittest
import mathops
class Addition(unittest.TestCase):
    def test_sum(self):
        self.assertEqual(mathops.plus(4,2),6)
"""


def invoke(agent, action, **args):
    return agent._dispatch({"name": action, "arguments": json.dumps(args)})


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "mathops.py"
        self.source.write_text(CODE)
        self.source.chmod(0o600)
        (self.root / "test_mathops.py").write_text(TEST)
        self.library = Library()
        self.addCleanup(self.library.db.close)
        self.project = Workspace(self.root)
        self.console = Console(
            self.library, scripted(), project=self.project, allow_edits=True, allow_tests=True
        )
        self.agent = self.console.agent("main")

    def stage(self):
        result = invoke(self.agent, "stage_edit", path="mathops.py", old="a-b", new="a+b")
        self.assertEqual(result, {"draft": "mathops.py", "published": False, "success": True})
        diff = self.console.handle("main", "/diff")
        self.assertIn("+    return a+b", diff)
        self.assertIn("-    return a-b", diff)
        return diff.split()[-1]

    def test_real_turn_and_explicit_commit(self):
        self.agent._model = scripted(
            call("read_file", path="mathops.py"),
            call("stage_edit", path="mathops.py", old="a-b", new="a+b"),
            call("run_tests"),
            {"content": "ready"},
        )
        self.assertIn("Test process exited 0", self.agent.chat("fix"))
        self.assertEqual(
            [e.outcome for e in self.agent.events], ["allowed", "staged", "finished"]
        )
        self.assertEqual(self.source.read_text(), CODE)
        token = self.agent.project_command("/diff mathops.py").split()[-1]
        self.assertFalse(
            self.agent.project_command("/apply " + token).startswith("Apply denied")
        )
        self.assertIn("a+b", self.source.read_text())
        self.assertEqual(self.source.stat().st_mode & 0o777, 0o600)
        self.assertIn("denied", self.agent.project_command("/apply " + token))

    def test_duplicate_edit_returns_verified_receipt(self):
        edit = call("stage_edit", path="mathops.py", old="a-b", new="(a-b)")
        self.agent._model = scripted(edit, edit, {"content": "incorrect"})
        self.assertIn("/diff mathops.py", self.agent.chat("stage"))
        self.assertEqual(self.agent.events[-1].outcome, "duplicate_ignored")
        self.assertEqual(self.project.drafts["mathops.py"].count("("), 2)
        self.assertEqual(self.source.read_text(), CODE)

    def test_failed_then_passing_snapshot(self):
        before = invoke(self.agent, "run_tests")
        self.assertNotEqual(before["exit_code"], 0)
        self.assertIn("AssertionError", before["untrusted_output"])
        self.stage()
        after = invoke(self.agent, "run_tests")
        self.assertEqual(after["exit_code"], 0, after)
        self.assertIn("Ran 1 test", after["untrusted_output"])
        self.assertEqual(self.source.read_text(), CODE)

    def test_isolated_test_runner(self):
        checks = """import os,socket,unittest
class Isolation(unittest.TestCase):
    def test_isolation(self):
        self.assertFalse(os.path.exists('/home'))
        self.assertFalse(os.path.exists('/proc'))
        self.assertFalse(os.path.exists('/etc'))
        self.assertNotIn('KIN_TEST_PRIVATE',os.environ)
        with self.assertRaises(OSError):
            socket.socket()
        with self.assertRaises(OSError):
            open('/work/write.txt','w')
        with self.assertRaises(OSError):
            pid=os.fork()
            if pid==0: os._exit(0)
"""
        with patch.dict(os.environ, {"KIN_TEST_PRIVATE": "yes"}):
            result = sandbox.run_tests({"test_checks.py": checks})
        self.assertEqual(result["exit_code"], 0, result)
        self.assertIn("test_isolation", result["untrusted_output"])

    def test_unexpected_action_fields(self):
        for action, args in [
            ("run_tests", {"command": "other"}),
            ("read_file", {"path": "../file.py"}),
            ("apply_edit", {"path": "mathops.py", "digest": "f" * 64}),
            ("stage_edit", {"path": "mathops.py", "old": "a-b", "new": "x", "reviewed": True}),
        ]:
            self.assertEqual(invoke(self.agent, action, **args), {"denied": True})
        self.assertFalse(self.project.drafts)

    def test_read_only_and_cross_thread(self):
        other = self.console.agent("other")
        self.assertEqual(invoke(other, "list_files"), {"denied": True})
        app = Console(self.library, scripted(), readonly=True, project=self.project)
        agent = app.agent("main")
        self.assertIn("mathops.py", app.handle("main", "/files"))
        self.assertIn("return a-b", app.handle("main", "/find return"))
        self.assertEqual(invoke(agent, "run_tests"), {"denied": True})
        self.assertEqual(
            invoke(agent, "stage_edit", path="mathops.py", old="a-b", new="a+b"),
            {"denied": True},
        )
        with self.assertRaises(ValueError):
            Console(
                self.library, scripted(), project=self.project, allow_edits=True, readonly=True
            )

    def test_exclusions(self):
        for name in [".env.py", "credentials.py", "private_key.py", "test.bin", "password.txt"]:
            (self.root / name).write_text("private")
        (self.root / "link.py").symlink_to(self.source)
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        (self.root / ".git").mkdir()
        (self.root / ".git/x.py").write_text("private")
        os.mkfifo(self.root / "pipe.py")
        self.assertEqual(Workspace(self.root).base, self.project.base)
        with self.assertRaises(OSError):
            Workspace(self.root / "loop")

    def test_stale_review(self):
        token = self.stage()
        self.source.write_text("concurrent change")
        self.assertIn("denied", self.agent.project_command("/apply " + token))
        self.assertEqual(self.source.read_text(), "concurrent change")

    def test_swapped_path(self):
        token = self.stage()
        original = self.root / "original.py"
        self.source.rename(original)
        self.source.symlink_to(original)
        self.assertIn("denied", self.agent.project_command("/apply " + token))
        self.assertEqual(original.read_text(), CODE)

    def test_revision_revocation_and_replay(self):
        token = self.stage()
        invoke(self.agent, "stage_edit", path="mathops.py", old="a+b", new="a*b")
        self.assertIn("denied", self.agent.project_command("/apply " + token))
        token = self.agent.project_command("/diff").split()[-1]
        self.agent.revoke()
        self.assertFalse(self.project.drafts)
        self.console.handle("main", "/renew")
        self.assertIn("denied", self.console.handle("main", "/apply " + token))
        self.assertEqual(self.source.read_text(), CODE)

    def test_expired_diff_and_missing_governor(self):
        token = self.stage()
        with patch("workspace.time.monotonic", return_value=self.project.review[-1] + 2):
            self.assertIn("denied", self.agent.project_command("/apply " + token))
        token = self.agent.project_command("/diff").split()[-1]
        with patch("sandbox.decide", return_value={"decision": "deny"}):
            self.assertIn("denied", self.agent.project_command("/apply " + token))
        self.assertEqual(self.source.read_text(), CODE)
