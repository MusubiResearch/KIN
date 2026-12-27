import json
import os
import unittest
from unittest.mock import Mock, patch

import learning
import sandbox
from authority import Grants
from console import Console
from kin_agent import KinAgent
from memory import Library
from semantic import Encoder
from tests.agent.test_agent import call, scripted


class Retrieval(unittest.TestCase):
    def setUp(self):
        self.lib = Library()
        self.addCleanup(self.lib.db.close)
        self.encoder = Encoder("local", "unused")
        self.encoder.batch = Mock(
            side_effect=lambda docs: [
                [1, 0] if "tires" in d or d == "car wheels" else [0, 1] for d in docs
            ]
        )
        self.app = Console(self.lib, Mock(), encoder=self.encoder)
        self.lib.append("main", "note", "The automobile needs new tires.")
        self.lib.append("other", "note", "SECRET car wheels")
        self.lib.append("main", "audit", "AUDIT car wheels")
        self.lib.append("main", "turn", json.dumps(["tea", "jasmine"]))

    def test_scope_cache_and_forget(self):
        def search():
            return self.app.handle("main", "/search car wheels")

        self.assertEqual(search(), "1  note  The automobile needs new tires.")
        self.assertNotIn("SECRET", str(self.encoder.batch.call_args))
        self.assertNotIn("AUDIT", str(self.encoder.batch.call_args))
        search()
        self.encoder.batch.assert_called_once()
        self.app.handle("main", "/forget 1")
        self.assertFalse(self.encoder.cache)
        self.app.handle("main", "/renew")
        self.assertEqual(search(), "No matches.")
        self.app.handle("main", "/clear main")
        self.assertFalse(self.encoder.cache)

    def test_no_recall_grant_or_wrong_query(self):
        agent = KinAgent(Mock(), library=self.lib, grants=Grants(), encoder=self.encoder)
        for obj, args in [
            (agent, {"query": "car wheels"}),
            (self.app.agent("main"), {"thread": "other", "query": "car wheels"}),
            (self.app.agent("main"), {"query": "A" * 129}),
        ]:
            self.assertTrue(
                obj._dispatch({"name": "search_memory", "arguments": json.dumps(args)})[
                    "denied"
                ]
            )
        self.encoder.batch.assert_not_called()

    def test_revocation_while_encoding(self):
        def revoke(docs):
            self.app.agent("main").revoke()
            return [[1, 0]] * len(docs)

        self.encoder.batch.side_effect = revoke
        self.assertIn("denied", self.app.handle("main", "/search car wheels"))
        self.assertFalse(self.encoder.cache)

    def test_changed_thread_fails_closed(self):
        def forget(docs):
            self.lib.forget("main", 1)
            return [[1, 0]] * len(docs)

        self.encoder.batch.side_effect = forget
        self.assertIn("denied", self.app.handle("main", "/search car wheels"))
        self.assertNotIn("tires", self.app.handle("main", "/audit"))

    def test_recall_sources_and_no_authority(self):
        def model(messages, tools):
            self.assertEqual(tools, [])
            self.assertNotIn("SECRET", str(messages))
            self.assertIn("tires", str(messages))
            return {"content": "Replace tires [1]."}

        agent = self.app.agent("main")
        agent._model = model
        text = self.app.handle("main", "/recall car wheels")
        self.assertIn("[1] note", text)
        self.assertIn("Replace tires", text)
        self.assertEqual(len(self.lib.entries("main", "turn")), 1)
        agent._model = scripted(call("save_note", text="approved"))
        with self.assertRaises(RuntimeError):
            self.app.handle("main", "/recall car wheels")
        self.assertEqual(len(self.lib.entries("main", "note")), 1)

    def test_semantic_skill_matches_and_ties(self):
        agent = self.app.agent("main")
        item = {"description": "new tires", "steps": ["Inspect tread"], "version": 1}
        book = {"safety": [item]}
        self.assertEqual(learning.related(agent, book, {}, "car wheels")[0].name, "safety")
        self.assertFalse(learning.related(agent, book, {"safety": True}, "car wheels"))
        book["second"] = [item]
        self.assertFalse(learning.related(agent, book, {}, "car wheels"))
        self.encoder.clear()
        self.encoder.batch.side_effect = RuntimeError()
        self.assertEqual(learning.related(agent, book, {}, "safety")[0].name, "safety")
        self.assertIn("denied", self.app.handle("main", "/search car wheels"))

    def test_invalid_vectors(self):
        with patch("semantic._UnixHTTP") as client:
            response = client.return_value.getresponse.return_value
            response.status = 200
            for index, values in [
                (0, [0] * 384),
                (0, [1]),
                (1, [1] + [0] * 383),
                (0, [float("nan")] * 384),
                (0, [True] + [0] * 383),
            ]:
                response.read.return_value = json.dumps(
                    {"data": [{"index": index, "embedding": values}]}
                ).encode()
                with self.assertRaises(RuntimeError):
                    Encoder("bad", "unused").batch(["test"])

    def test_encoder_is_isolated_and_cpu_only(self):
        args = sandbox._model_command("/ipc", "bge-small-en-v1.5-f16", True, embedding=True)
        for flag in ("--unshare-all", "--clearenv", "--offline", "--embedding"):
            self.assertIn(flag, args)
        self.assertNotIn("--dev-bind", args)
        self.assertEqual(args[args.index("-ngl") + 1], "0")

    @unittest.skipUnless(os.getenv("KIN_LIVE_ENCODER") == "1", "requires local KIN encoder")
    def test_live_paraphrases(self):
        with sandbox.inference(embedding=True) as profile:
            self.lib.append("main", "note", "I prefer jasmine tea to coffee.")
            app = Console(self.lib, Mock(), encoder=Encoder(*profile))
            self.assertIn("tires", app.handle("main", "/search car wheels"))
            self.assertIn("jasmine tea", app.handle("main", "/search my favorite hot beverage"))
            self.assertNotIn("SECRET", app.handle("main", "/search car wheels"))
            self.assertEqual(app.handle("main", "/search hello"), "No matches.")
            book = {
                "auth": [
                    {
                        "description": "Investigate suspicious sign-ins and abnormal authentication activity.",
                        "steps": ["Inspect access records."],
                        "version": 1,
                    }
                ]
            }
            self.assertEqual(
                learning.related(app.agent("main"), book, {}, "unauthorized logins")[0].name,
                "auth",
            )
