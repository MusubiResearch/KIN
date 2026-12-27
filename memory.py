"""Private local thread storage. Only trusted host code chooses the thread."""

import json
import os
import re
import secrets
import sqlite3
import stat
from pathlib import Path

import shield


def checked(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name):
        raise ValueError("Thread names use 1–40 letters, digits, hyphens or underscores")
    return name


class Library:
    def __init__(self, root=None):
        if root is None:
            self.db = sqlite3.connect(":memory:")
        else:
            root = Path(root)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._check(root, True)
            path = root / "threads.sqlite3"
            fd = os.open(path, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600)
            try:
                self._check(path, False)
            finally:
                os.close(fd)
            self.db = sqlite3.connect(path)
        self.db.executescript("""
            PRAGMA secure_delete=ON;
            PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS profile (id INTEGER PRIMARY KEY, uid INTEGER, token TEXT);
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT, thread TEXT, kind TEXT, body TEXT,
                stamp TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS by_thread ON items(thread,kind,id);
        """)
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO profile VALUES (1,?,?)",
                (os.geteuid(), secrets.token_hex(16)),
            )
            uid, self.profile = self.db.execute(
                "SELECT uid,token FROM profile WHERE id=1"
            ).fetchone()
            if uid != os.geteuid():
                raise PermissionError("Profile owner changed")

    @staticmethod
    def _check(path, directory):
        meta = path.lstat()
        kind = (
            stat.S_ISDIR(meta.st_mode)
            if directory
            else stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
        )
        if not kind or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
            raise PermissionError("Private KIN storage required")

    def names(self):
        return [
            row[0]
            for row in self.db.execute("SELECT DISTINCT thread FROM items ORDER BY thread")
        ]

    def entries(self, name, kind, limit=100):
        return self.db.execute(
            "SELECT id,body FROM items WHERE thread=? AND kind=? ORDER BY id DESC LIMIT ?",
            (checked(name), kind, limit),
        ).fetchall()[::-1]

    def recent_chat(self, name):
        """Only direct chat has explicit provenance for automatic replay."""
        return self.db.execute(
            """SELECT id,body FROM items WHERE thread=? AND kind='turn'
            AND id IN (SELECT CAST(body AS INTEGER) FROM items WHERE thread=? AND kind='replay')
            ORDER BY id DESC LIMIT 4""",
            (checked(name), name),
        ).fetchall()[::-1]

    def append(self, name, kind, body):
        self.append_many(name, [(kind, body)])

    def append_many(self, name, items):
        """Commit related records together, including per-kind retention."""
        with self.db:
            for kind, body in items:
                replay = kind == "chat"
                if replay:
                    kind = "turn"
                limit = {
                    "turn": 500,
                    "note": 8,
                    "audit": 512,
                    "thread": 1,
                    "plan": 1,
                    "skills": 1,
                    "security": 128,
                }[kind]
                record = self.db.execute(
                    "INSERT INTO items(thread,kind,body) VALUES (?,?,?)",
                    (checked(name), kind, body),
                )
                if replay:
                    self.db.execute(
                        "INSERT INTO items(thread,kind,body) VALUES (?,'replay',?)",
                        (name, str(record.lastrowid)),
                    )
                    self.db.execute(
                        """DELETE FROM items WHERE thread=? AND kind='replay' AND id NOT IN
                    (SELECT id FROM items WHERE thread=? AND kind='replay' ORDER BY id DESC LIMIT 4)""",
                        (name, name),
                    )
                self.db.execute(
                    """DELETE FROM items WHERE thread=? AND kind=? AND id NOT IN
                    (SELECT id FROM items WHERE thread=? AND kind=? ORDER BY id DESC LIMIT ?)""",
                    (name, kind, name, kind, limit),
                )

    def recall_rows(self, name):
        rows = self.db.execute(
            "SELECT id,kind,body,stamp FROM items WHERE thread=? AND kind IN ('turn','note')",
            (checked(name),),
        ).fetchall()

        return [
            row
            for row in rows
            if shield.safe_context(row[2] if row[1] == "note" else json.loads(row[2]))
        ]

    def search(self, name, query):
        """Rank literal terms, then prefer approved notes and more recent exchanges."""
        terms = list(dict.fromkeys(query.casefold().split()))[:8]
        if not terms:
            raise ValueError("Empty query")
        hits = []
        rows = self.recall_rows(name)
        for key, kind, body, stamp in rows:
            text = body if kind == "note" else " / ".join(json.loads(body))
            folded = text.casefold()
            matches = [folded.find(term) for term in terms if term in folded]
            if matches:
                start = max(0, min(matches) - 60)
                hits.append(
                    (
                        (len(matches), kind == "note", key),
                        {
                            "id": key,
                            "kind": kind,
                            "utc": stamp,
                            "excerpt": text[start : start + 240],
                        },
                    )
                )
        return [item for _, item in sorted(hits, reverse=True)[:4]]

    def discard_plan(self, name):
        with self.db:
            self.db.execute(
                "DELETE FROM items WHERE thread=? AND kind='plan'", (checked(name),)
            )

    def forget(self, name, key):
        with self.db:
            return self.db.execute(
                "DELETE FROM items WHERE thread=? AND kind='note' AND id=?",
                (checked(name), key),
            ).rowcount

    def clear(self, name):
        with self.db:
            self.db.execute("DELETE FROM items WHERE thread=?", (checked(name),))
