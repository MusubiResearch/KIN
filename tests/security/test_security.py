"""Defensive integration tests. Every read and write is synthetic."""

import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import sandbox
from authority import Grants
from kin_agent import GATE, KinAgent
from tests.agent.test_agent import call, scripted


class SessionTests(unittest.TestCase):
    def test_identity_is_local_and_unique(self):
        first, second = KinAgent(scripted()), KinAgent(scripted())
        self.assertEqual(first.identity.uid, os.geteuid())
        self.assertEqual(first.identity.pid, os.getpid())
        self.assertNotEqual(first.identity.session, second.identity.session)
        with self.assertRaises(AttributeError):
            first.identity.uid = 0

    def test_invalid_policy(self):
        for lifetime in (0, -1, True, 9999999):
            with self.assertRaises(ValueError):
                KinAgent(scripted(), ttl_seconds=lifetime)
        with self.assertRaises(ValueError):
            KinAgent(scripted(), grants=Grants(frozenset({"missing"})))
        with self.assertRaises(ValueError):
            KinAgent(scripted(), grants=Grants(review_notes=True))

    def test_read_scope(self):
        def model(messages, tools):
            self.assertEqual([t["function"]["name"] for t in tools], ["read_report"])
            return call("read_report", id="private")

        agent = KinAgent(
            model,
            reports={"demo": "ok", "private": "not delegated"},
            grants=Grants(frozenset({"demo"})),
        )
        self.assertEqual(agent.chat("read"), "KIN denied the request.")

    def test_no_tools_even_if_callback_exists(self):
        review = Mock(return_value=True)

        def model(messages, tools):
            self.assertEqual(tools, [])
            return call("save_note", text="note")

        agent = KinAgent(model, approve=review, grants=Grants())
        self.assertEqual(agent.chat("write"), "KIN denied the request.")
        review.assert_not_called()

    def test_untrusted_identity_is_not_a_grant(self):
        for field in ("session", "uid", "reports", "review_notes", "agent", "approved"):
            request = call("save_note", text="test")
            request["tool_calls"][0]["function"][field] = True
            review = Mock(return_value=True)
            agent = KinAgent(scripted(request), approve=review)
            agent.chat("test")
            review.assert_not_called()
            self.assertEqual(agent.notes, ())

    def test_cannot_reuse_another_sessions_response(self):
        other = KinAgent(scripted(), approve=lambda _: True)
        verdict = sandbox.decide(
            GATE,
            other._session.envelope(
                call("save_note", text="hello")["tool_calls"][0]["function"]
            ),
        )
        self.assertEqual(verdict["proposal"]["decision"], "ask")
        review = Mock(return_value=True)
        agent = KinAgent(scripted(call("save_note", text="hello")), approve=review)
        with patch("sandbox.decide", return_value=verdict):
            agent.chat("test")
        self.assertFalse(agent.notes)
        review.assert_not_called()

    def test_mismatched_proposal_in_same_session(self):
        review = Mock(return_value=True)
        agent = KinAgent(scripted(call("save_note", text="requested")), approve=review)
        verdict = {
            "session": agent.identity.session,
            "proposal": {"decision": "ask", "text": "other"},
        }
        with patch("sandbox.decide", return_value=verdict):
            self.assertEqual(agent.chat("test"), "KIN denied the request.")
        review.assert_not_called()

    def test_approval_cannot_outlive_revocation(self):
        def review(_):
            agent.revoke()
            return True

        agent = KinAgent(scripted(call("save_note", text="note")), approve=review)
        agent.chat("test")
        self.assertFalse(agent.active)
        self.assertFalse(agent.notes)
        self.assertIn("revoked", agent.chat("next"))

    def test_timeout_during_approval(self):
        for ttl in (10, 1800):
            with patch("time.monotonic", return_value=100) as clock:

                def review(_):
                    clock.return_value = 161
                    return True

                agent = KinAgent(
                    scripted(call("save_note", text="note")), approve=review, ttl_seconds=ttl
                )
                agent.chat("review")
                self.assertFalse(agent.notes)
                self.assertEqual(agent.active, ttl > 61)

    def test_inactive_session_does_not_call_model(self):
        model = Mock()
        agent = KinAgent(model)
        for target in ("authority.os.getpid", "authority.os.geteuid"):
            with patch(target, return_value=-1):
                self.assertIn("revoked", agent.chat("test"))
        agent.revoke()
        agent.chat("test")
        model.assert_not_called()

    def test_revoke_while_thinking(self):
        def model(messages, tools):
            agent.revoke()
            return call("read_report", id="demo")

        agent = KinAgent(model, reports={"demo": "sample"})
        self.assertIn("revoked", agent.chat("read"))
        self.assertEqual(agent.events[-1].outcome, "inactive")


class IsolationTests(unittest.TestCase):
    def test_missing_sandbox_never_falls_back(self):
        review = Mock(return_value=True)
        agent = KinAgent(scripted(call("save_note", text="note")), approve=review)
        with patch("sandbox.BWRAP", "/absent/bwrap"):
            self.assertEqual(agent.chat("test"), "KIN denied the request.")
        review.assert_not_called()

    def test_gate_is_in_distinct_namespaces(self):
        cmd = sandbox._gate_command(GATE)
        pos = cmd.index(sandbox.BWRAP) + 1
        with tempfile.TemporaryFile() as status:
            fd = status.fileno()
            cmd[pos:pos] = ["--info-fd", str(fd)]
            run = subprocess.run(
                cmd,
                input=b"{}",
                env={},
                timeout=4,
                capture_output=True,
                check=True,
                pass_fds=(fd,),
            )
            self.assertEqual(json.loads(run.stdout), {"decision": "deny"})
            status.seek(0)
            info = json.load(status)
        for ns in ("mnt", "net", "pid", "ipc", "uts"):
            self.assertNotEqual(info[ns + "-namespace"], os.stat("/proc/self/ns/" + ns).st_ino)

    def test_sandbox_cannot_see_user_directories(self):
        cmd = sandbox._gate_command(GATE)
        # Use the same mount list, with a test-only read-only executable.
        if os.path.isfile("/usr/bin/dash"):
            cmd[cmd.index(str(GATE))] = "/usr/bin/dash"
            cmd.extend(["-c", 'test "$@"', "probe"])
        else:
            cmd[cmd.index(str(GATE))] = "/usr/bin/test"
        for path in ("/home", "/etc", "/proc", "/usr", "/tmp", "/dev"):
            result = subprocess.run(
                [*cmd, "!", "-e", path], timeout=4, env={}, capture_output=True, check=False
            )
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
