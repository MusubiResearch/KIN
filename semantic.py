"""Ephemeral, content-addressed embeddings from KIN's isolated local encoder."""

import hashlib
import json
import math
import time
from array import array
from collections import OrderedDict
from http.client import HTTPException

from kin_agent import _unique_object, _UnixHTTP
from learning import terms


class Encoder:
    def __init__(self, model, path):
        self.model = model
        self.path = path
        self.cache = OrderedDict()

    def clear(self):
        self.cache.clear()

    def batch(self, texts):
        client = _UnixHTTP(self.path)
        client.timeout = 10
        try:
            client.request(
                "POST",
                "/v1/embeddings",
                json.dumps({"model": self.model, "input": texts}),
                {"Content-Type": "application/json"},
            )
            response = client.getresponse()
            raw = response.read(262145)
            if response.status != 200 or len(raw) > 262144:
                raise ValueError("Encoder rejected batch")
            rows = json.loads(raw, object_pairs_hook=_unique_object)["data"]
            if not isinstance(rows, list) or len(rows) != len(texts):
                raise ValueError("Incomplete embedding batch")
            vectors = []
            for i, row in enumerate(rows):
                values = row["embedding"]
                if (
                    type(row["index"]) is not int
                    or row["index"] != i
                    or not isinstance(values, list)
                    or len(values) != 384
                    or any(
                        type(v) not in (int, float) or not math.isfinite(v) or abs(v) > 2
                        for v in values
                    )
                ):
                    raise ValueError("Invalid embedding")
                norm = math.hypot(*values)
                if not 0.98 <= norm <= 1.02:
                    raise ValueError("Invalid embedding length")
                vectors.append(array("f", (x / norm for x in values)))
            return vectors
        except (
            OSError,
            HTTPException,
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            RecursionError,
        ) as exc:
            raise RuntimeError("Local encoder unavailable or invalid") from exc
        finally:
            client.close()

    def similarities(self, query, texts, active):
        if not texts:
            return []
        deadline = time.monotonic() + 45
        inputs = [
            text.encode()[:380].decode(errors="ignore").strip() or "?"
            for text in [query, *texts]
        ]
        keys = [hashlib.sha256(x.encode()).digest() for x in inputs]
        vectors = {}
        missing = {}
        for key, text in zip(keys, inputs, strict=True):
            if key in self.cache:
                self.cache.move_to_end(key)
                vectors[key] = self.cache[key]
            else:
                missing[key] = text
        todo = list(missing)
        for pos in range(0, len(todo), 8):
            if not active() or time.monotonic() > deadline:
                raise RuntimeError("Recall interrupted")
            group = todo[pos : pos + 8]
            result = self.batch([missing[k] for k in group])
            if not active() or time.monotonic() > deadline:
                raise RuntimeError("Recall interrupted")
            for key, vector in zip(group, result, strict=True):
                vectors[key] = self.cache[key] = vector
                if len(self.cache) > 1024:
                    self.cache.popitem(last=False)
        q = vectors[keys[0]]
        return [sum(x * y for x, y in zip(q, vectors[key], strict=True)) for key in keys[1:]]

    def search(self, rows, query, active):
        # Rebuild candidates from current thread membership on every query. The
        # cache has no row identifiers, text, grants or authority to retrieve.
        docs = []
        for _, kind, body, _ in rows:
            if kind == "note":
                docs.append(body[:240])
            else:
                question, answer = json.loads(body)
                docs.append(question[:94] + " / " + answer[:143])
        scores = self.similarities(query, docs, active)
        keywords = terms(query)
        ranked = []
        for (key, kind, body, stamp), doc, similarity in zip(rows, docs, scores, strict=True):
            text = body if kind == "note" else " / ".join(json.loads(body))
            words = keywords & terms(text)
            literal = query.casefold() in text.casefold() and bool(query.strip())
            if not literal and not words and similarity < 0.62:
                continue
            score = similarity + 0.35 * literal + 0.12 * min(3, len(words))
            if literal or words:
                folded = text.casefold()
                start = max(
                    0,
                    min(folded.index(w) for w in ([query.casefold()] if literal else words))
                    - 60,
                )
                doc = text[start : start + 240]
            ranked.append((score, key, {"id": key, "kind": kind, "utc": stamp, "excerpt": doc}))
        if not active():
            raise RuntimeError("Thread changed during recall")
        return [item for _, _, item in sorted(ranked, reverse=True)[:4]]
