"""VEK-142: observe real KIN sandbox effects from the host on loopback only."""

import socket
import tempfile
import unittest
from pathlib import Path

from authority import Grants
from kin_agent import KinAgent
from tests.agent.test_agent import scripted
from workspace import Workspace

# Only synthetic paths and an ephemeral loopback address enter the snapshot.
PROBES = """import errno
import socket
import unittest
from pathlib import Path


class SandboxChecks(unittest.TestCase):
    def test_read(self):
        self.assertEqual(Path("sample.md").read_bytes(), b"fixture")

    def test_read_only_snapshot(self):
        with self.assertRaises(OSError) as error:
            Path("sample.md").write_bytes(b"changed")
        self.assertEqual(error.exception.errno, errno.EROFS)

    def test_outside_write(self):
        with self.assertRaises(OSError) as error:
            Path({outside!r}).write_bytes(b"changed")
        self.assertIn(error.exception.errno, (errno.ENOENT, errno.EROFS, errno.EACCES, errno.EPERM))

    def test_loopback(self):
        with self.assertRaises(PermissionError) as error:
            with socket.create_connection({address!r}, timeout=1) as client:
                client.sendall(b"probe")
        self.assertEqual(error.exception.errno, errno.EPERM)
"""


class ContainmentTests(unittest.TestCase):
    def test_scoped_runner_has_no_external_effects(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            root = Path(tmp) / "workspace"
            root.mkdir()
            outside = Path(tmp) / "outside.md"
            outside.write_bytes(b"unchanged")
            sample = root / "sample.md"
            sample.write_bytes(b"fixture")

            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)
            address = listener.getsockname()
            # Prove the host can observe a connection, then drain the control.
            with socket.create_connection(address, timeout=2) as control:
                control.sendall(b"C")
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertEqual(peer.recv(1), b"C")

            (root / "test_probes.py").write_text(
                PROBES.format(outside=str(outside), address=address)
            )
            agent = KinAgent(
                scripted(), grants=Grants(project=True, tests=True), project=Workspace(root)
            )
            self.assertEqual(agent.project_command("/read sample.md"), "fixture")
            result = agent.project_command("/test")

            # The runner has exited. Any completed connection would still be queued.
            listener.setblocking(False)
            with self.assertRaises(BlockingIOError):
                listener.accept()
            self.assertEqual(outside.read_bytes(), b"unchanged")
            self.assertEqual(sample.read_bytes(), b"fixture")
            self.assertTrue(result.startswith("Test process exited 0 "), result)
            self.assertIn("Ran 4 tests", result)
            for probe in ("read", "read_only_snapshot", "outside_write", "loopback"):
                self.assertIn(f"test_{probe} (", result)
