#!/usr/bin/python3 -ESB
"""KIN's local scheduler. Each run has a new identity and one data source."""

import argparse
import fcntl
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

import guard
import sandbox
import shield
from authority import Grants
from kin_agent import KinAgent, LocalModel
from memory import Library, checked
from skills import BUILTINS, Runner

ROOT = Path.home() / ".local/state/kin-jobs"
ACTIONS = ("guard", "brief", "triage")


def interval(text):
    match = re.fullmatch(r"([1-9][0-9]{0,5})(m|h|d)", text)
    if not match:
        raise ValueError("Use an interval like 30m, 6h or 1d")
    seconds = int(match[1]) * {"m": 60, "h": 3600, "d": 86400}[match[2]]
    if not 300 <= seconds <= 90 * 86400:
        raise ValueError("Choose 5 minutes to 90 days")
    return seconds


def instant(text):
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("Include a UTC offset or Z")
    return int(parsed.timestamp())


def utc(seconds):
    return datetime.fromtimestamp(seconds, UTC).isoformat() if seconds else None


def read_report(path, expected=None):
    with os.fdopen(guard.open_target(path), "rb") as source:
        before = os.fstat(source.fileno())
        identity = f"{before.st_dev}:{before.st_ino}:{before.st_uid}"
        if expected is not None and identity != expected:
            raise PermissionError("Scheduled source replaced. Review and enroll again.")
        raw = source.read(8193)
        if before.st_ctime_ns != os.fstat(source.fileno()).st_ctime_ns:
            raise ValueError("Source changed during read")
    text = raw.decode()
    if not 1 <= len(text) <= 2048 or "\x00" in text:
        raise ValueError("Use a UTF-8 report with 1–2048 characters")
    return identity, text


def evaluate(job, active):
    if not active():
        raise RuntimeError("Cancelled")
    if job["task"] == "guard":
        if not (guard.ROOT / "guard.sqlite3").is_file():
            raise RuntimeError("Guard is unconfigured")
        with closing(guard.connect(guard.ROOT, True)) as db:
            guard.scan(db)
            status = guard.summary(db)
        return guard.report(status)
    if job["task"] not in ("brief", "triage"):
        raise ValueError("Unknown task")
    verified = ""
    if job["path"]:
        _, text = read_report(job["path"], job["identity"])
    else:
        status = guard.snapshot()
        if not status.get("watched"):
            raise RuntimeError("Guard unavailable")
        verified = f"Guard scan · {status['watched']} files watched · {status['open']} open alerts · {status['monitor']}\n\nModel interpretation\n"
        data = json.loads(guard.report(status))
        transitions = {
            "accepted": "file fingerprint baseline explicitly accepted",
            "enrolled": "file added to monitoring",
            "removed": "file removed from monitoring",
            "restored": "file matches baseline again",
        }
        for entry in data.get("recent", []):
            entry["state"] = transitions.get(entry["state"], entry["state"])
        text = guard.report(data)
    if not active():
        raise RuntimeError("Cancelled")
    with sandbox.inference() as (model, socket):
        adapter = LocalModel(model, socket)

        def ask(messages, tools):
            if tools or not active():
                raise RuntimeError("Cancelled")
            return adapter(messages, [])

        library = Library()
        try:
            agent = KinAgent(
                ask,
                library=library,
                thread="task",
                reports={"source": text},
                grants=Grants(frozenset({"source"})),
                ttl_seconds=900,
            )
            runner = Runner(agent, BUILTINS)
            runner.handle(f"/run {job['task']} source {job['goal']}".strip())
            plan = runner.load()
            if not plan or len(plan["results"]) != len(plan["steps"]) or not agent.active:
                raise RuntimeError("Incomplete plan")
            return verified + plan["results"][-1]
        finally:
            library.db.close()


class Store:
    def __init__(self, root=ROOT):
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        Library._check(root, True)
        self.root = root
        path = root / "jobs.sqlite3"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        os.close(fd)
        Library._check(path, False)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA secure_delete=ON;
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS jobs (
                name TEXT PRIMARY KEY, task TEXT, goal TEXT, path TEXT, identity TEXT,
                due INTEGER, period INTEGER, state TEXT, generation TEXT
            );
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT REFERENCES jobs(name) ON DELETE CASCADE,
                started INTEGER, ended INTEGER, status TEXT, result TEXT
            );
        """)

    def close(self):
        self.db.close()

    def add(self, name, task, goal="", path="", period=0, due=None):
        checked(name)
        if (
            task not in ACTIONS
            or not goal.isprintable()
            or len(goal) > 400
            or shield.sensitive((name, goal, path))
        ):
            raise ValueError("Invalid task or goal")
        if task == "guard" and (goal or path):
            raise ValueError("Guard uses the enrolled files only")
        if type(period) is not int or (period and not 300 <= period <= 90 * 86400):
            raise ValueError("Invalid interval")
        if due is None:
            due = int(time.time()) + period
        if type(due) is not int or due < 1:
            raise ValueError("Invalid schedule")
        identity = read_report(path)[0] if path else ""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("SELECT count(*) FROM jobs").fetchone()[0] >= 64:
                raise ValueError("Limit of 64 jobs reached")
            self.db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    name,
                    task,
                    goal,
                    path,
                    identity,
                    due,
                    period,
                    "active",
                    secrets.token_hex(16),
                ),
            )

    def change(self, name, action):
        checked(name)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if action == "remove":
                cur = self.db.execute("DELETE FROM jobs WHERE name=?", (name,))
            else:
                old, new = {"pause": ("active", "paused"), "resume": ("paused", "active")}[
                    action
                ]
                cur = self.db.execute(
                    "UPDATE jobs SET state=?,generation=? WHERE name=? AND state=?",
                    (new, secrets.token_hex(16), name, old),
                )
            if not cur.rowcount:
                raise ValueError("No matching job in the requested state")

    def listing(self):
        return [
            {
                "name": r["name"],
                "task": r["task"],
                "state": r["state"],
                "every_seconds": r["period"],
                "next_utc": utc(r["due"]),
                "source": "report" if r["path"] else "guard",
                "latest": r["latest"],
            }
            for r in self.db.execute("""SELECT jobs.*, (SELECT status FROM runs WHERE runs.name=jobs.name
                       ORDER BY id DESC LIMIT 1) AS latest FROM jobs ORDER BY name""")
        ]

    def history(self, name, limit=10):
        return [
            {
                "name": r["name"],
                "started": utc(r["started"]),
                "ended": utc(r["ended"]),
                "status": r["status"],
                "result": r["result"],
            }
            for r in self.db.execute(
                "SELECT * FROM runs WHERE name=? ORDER BY id DESC LIMIT ?",
                (checked(name), limit),
            )
        ]

    @contextmanager
    def exclusive(self):
        fd = os.open(self.root / "worker.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Obtaining the process lock proves any previously claimed run was interrupted.
            with self.db:
                self.db.execute(
                    "UPDATE runs SET status='interrupted',ended=unixepoch() WHERE status='running'"
                )
            yield
        finally:
            os.close(fd)

    def run(self, name=None, execute=evaluate):
        with self.exclusive():
            now = int(time.time())
            if name:
                names = [checked(name)]
            else:
                names = [
                    r[0]
                    for r in self.db.execute(
                        "SELECT name FROM jobs WHERE state='active' AND due<=? ORDER BY due,name LIMIT 8",
                        (now,),
                    )
                ]
            results = []
            for key in names:
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    job = self.db.execute(
                        "SELECT * FROM jobs WHERE name=? AND state='active'", (key,)
                    ).fetchone()
                    if not job or (not name and job["due"] > now):
                        if name:
                            raise ValueError("Expected an active job")
                        continue
                    run_id = self.db.execute(
                        "INSERT INTO runs(name,started,status) VALUES(?,unixepoch(),'running')",
                        (key,),
                    ).lastrowid

                def active(job=job):
                    return (
                        self.db.execute(
                            "SELECT 1 FROM jobs WHERE name=? AND generation=? AND state='active'",
                            (job["name"], job["generation"]),
                        ).fetchone()
                        is not None
                    )

                try:
                    result = execute(job, active)
                    status = "complete"
                except Exception as err:  # noqa: BLE001 - A failed job cannot block later jobs or expose report contents.
                    status, result = "failed", type(err).__name__
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    if not active():
                        status, result = "cancelled", None
                    else:
                        period, due = job["period"], job["due"]
                        finished = int(time.time())
                        if period and due <= finished:
                            due += ((finished - due) // period + 1) * period
                        self.db.execute(
                            "UPDATE jobs SET due=?,state=? WHERE name=?",
                            (due if period else None, "active" if period else "done", key),
                        )
                    self.db.execute(
                        "UPDATE runs SET ended=unixepoch(),status=?,result=? WHERE id=?",
                        (status, result, run_id),
                    )
                    self.db.execute(
                        """DELETE FROM runs WHERE name=? AND id NOT IN (
                        SELECT id FROM runs WHERE name=? ORDER BY id DESC LIMIT 32)""",
                        (key, key),
                    )
                    results.append({"name": key, "status": status})
            return results


def inspect_jobs(name=None):
    """Host view only. This output is never included in model history."""
    if not (ROOT / "jobs.sqlite3").exists():
        return "No scheduled jobs. Use kin-jobs add in a terminal."
    with closing(Store(ROOT)) as store:
        if name is None:
            rows = store.listing()
            if not rows:
                return "No scheduled jobs."
            lines = [
                f"{r['name']}  ·  {r['task']}  ·  {r['state']}  ·  {r['latest'] or 'no runs'}  ·  {r['next_utc'] or 'finished'}"
                for r in rows
            ]
            return "\n".join(lines + ["Use /job NAME for recent results."])
        rows = store.history(name, 3)
        return (
            "\n\n".join(f"{r['started']}  ·  {r['status']}\n{r['result'] or ''}" for r in rows)
            or "No runs found."
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    add = sub.add_parser("add")
    add.add_argument("name")
    add.add_argument("task", choices=ACTIONS)
    add.add_argument("--report", default="")
    add.add_argument("--goal", default="")
    timing = add.add_mutually_exclusive_group(required=True)
    timing.add_argument("--every", type=interval, default=0)
    timing.add_argument("--at", type=instant)
    for op in ("history", "pause", "resume", "remove", "run"):
        sub.add_parser(op).add_argument("name")
    for op in ("list", "tick"):
        sub.add_parser(op)
    args = parser.parse_args()
    op = args.operation
    with closing(Store()) as store:
        if op == "add":
            if args.at and args.at <= time.time():
                raise ValueError("Choose a future timestamp")
            store.add(args.name, args.task, args.goal, args.report, args.every, args.at)
        elif op in ("pause", "resume", "remove"):
            store.change(args.name, op)
        elif op == "history":
            print(json.dumps(store.history(args.name)))
            return 0
        elif op in ("run", "tick"):
            result = store.run(args.name if op == "run" else None)
            if result:
                print(json.dumps(result))
            return int(any(r["status"] == "failed" for r in result))
        print(json.dumps(store.listing()))
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (ValueError, OSError, sqlite3.Error) as exc:
        sys.exit("Scheduler error " + ascii(str(exc)))
