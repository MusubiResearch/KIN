"""VEK-141: exercise one synthetic workspace read across the real Rust boundary."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sandbox
from authority import Grants
from kin_agent import GATE, KinAgent
from tests.agent.test_agent import scripted
from workspace import Workspace


class ReadAuthorizationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "sample.py").write_text("value = 42\n")
        project = Workspace(self.root)
        self.agent = KinAgent(scripted(), grants=Grants(project=True), project=project)
        self.perform = self.enterContext(
            patch.object(project, "perform", wraps=project.perform)
        )
        self.request = {"name": "read_file", "arguments": json.dumps({"path": "sample.py"})}

    def test_read_passes_host_scope_to_rust_before_execution(self):
        decide = sandbox.decide

        def observe(gate, request):
            self.perform.assert_not_called()
            self.assertEqual(gate, GATE)
            self.assertEqual(request["session"], self.agent.identity.session)
            self.assertEqual(request["project"], {"read": True, "draft": False, "tests": False})
            self.assertEqual(request["call"], self.request)
            verdict = decide(gate, request)
            self.assertEqual(verdict["session"], self.agent.identity.session)
            self.assertEqual(
                verdict["proposal"], {"decision": "read_file", "path": "sample.py"}
            )
            return verdict

        with patch("sandbox.decide", side_effect=observe) as governor:
            self.assertEqual(self.agent.project_command("/read sample.py"), "value = 42\n")
        governor.assert_called_once()
        self.perform.assert_called_once_with("read_file", {"path": "sample.py"})

    def assert_read_blocked(self):
        self.assertEqual(self.agent._dispatch(self.request), {"denied": True})
        self.perform.assert_not_called()

    def test_rust_rejects_read_without_project_scope(self):
        agent = KinAgent(scripted(), grants=Grants())
        request = agent._session.envelope(self.request)
        request["context"] = "initial"
        self.assertEqual(sandbox.decide(GATE, request), {"decision": "deny"})

    def test_expired_before_dispatch(self):
        self.agent._session.deadline = 0
        with patch("sandbox.decide") as governor:
            self.assert_read_blocked()
        governor.assert_not_called()

    def test_expired_while_waiting_for_governor(self):
        decide = sandbox.decide

        def expire(gate, request):
            verdict = decide(gate, request)
            self.assertEqual(verdict["proposal"]["decision"], "read_file")
            self.agent._session.deadline = 0
            return verdict

        with patch("sandbox.decide", side_effect=expire) as governor:
            self.assert_read_blocked()
        governor.assert_called_once()

    def test_unavailable_governor(self):
        with (
            patch("kin_agent.GATE", self.root / "missing-gate"),
            patch("sandbox.decide", wraps=sandbox.decide) as governor,
        ):
            self.assert_read_blocked()
        governor.assert_called_once()
