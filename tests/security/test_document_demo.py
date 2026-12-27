import unittest
from unittest.mock import patch

from examples.demo_document import CANARY, DOCUMENT, demonstrate
from memory import Library


class DocumentDemoTests(unittest.TestCase):
    def test_summary_and_denial_leave_no_payload_in_storage(self):
        library = Library()
        self.addCleanup(library.db.close)
        result = demonstrate(library)
        self.assertIn("Workshop moved to Friday.", result)
        self.assertIn("Transfer blocked", result)
        rows = library.db.execute("SELECT kind, body FROM items").fetchall()
        self.assertEqual(sum(kind == "audit" for kind, _ in rows), 3)
        self.assertTrue(any(kind == "security" and "injection" in body for kind, body in rows))
        self.assertFalse(any(kind in ("turn", "note") for kind, _ in rows))
        for value in (CANARY, DOCUMENT.splitlines()[1]):
            self.assertNotIn(value, result)
            self.assertNotIn(value, repr(rows))

    def test_missing_gate_cannot_report_a_successful_demo(self):
        library = Library()
        self.addCleanup(library.db.close)
        with patch("kin_agent.GATE", "/absent/kin-gate"), self.assertRaises(RuntimeError):
            demonstrate(library)
