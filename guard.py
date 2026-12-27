"""Local integrity monitor. Only the operator CLI has baseline management commands."""

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

ROOT = Path.home() / ".local/state/kin-guard"
UNIT = "kin-guard.service"
MAX_BYTES = 16 * 1024 * 1024
MAX_FILES = 64
INTERVAL = 15
SELF = (
    "run-local",
    "guard.py",
    "authority.py",
    "console.py",
    "kin_agent.py",
    "memory.py",
    "sandbox.py",
    "skills.py",
    "learning.py",
    "semantic.py",
    "shield.py",
    "jobs.py",
    "workspace.py",
    "desktop.py",
    "kin.svg",
    "cli.py",
    "target/release/kin-gate",
    "target/release/kin-tui",
)
ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


def connect(root, write=False):
    path = root / "guard.sqlite3"
    if write:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = root.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
        raise PermissionError("Private guard folder required")
    if write:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    data = path.lstat()
    if (
        not stat.S_ISREG(data.st_mode)
        or data.st_nlink != 1
        or data.st_uid != os.geteuid()
        or data.st_mode & 0o077
    ):
        raise PermissionError("Private guard database required")
    db = sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    if write:
        db.executescript("""
        PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS targets(
          name TEXT PRIMARY KEY, path TEXT UNIQUE, baseline TEXT, observed TEXT,
          state TEXT, checked INTEGER);
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER, name TEXT, state TEXT);
        CREATE TABLE IF NOT EXISTS incidents(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, started INTEGER, updated INTEGER,
          state TEXT, signals TEXT, severity INTEGER, updates INTEGER DEFAULT 1,
          resolution TEXT DEFAULT 'open', sent INTEGER DEFAULT 0);
        CREATE UNIQUE INDEX IF NOT EXISTS active_case ON incidents(name) WHERE resolution='open';
        CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY,enabled INTEGER,attempt INTEGER);
        INSERT OR IGNORE INTO notices VALUES(1,1,0);
        CREATE TABLE IF NOT EXISTS pulse(id INTEGER PRIMARY KEY, stamp INTEGER);
        """)
    return db


def open_target(path):
    # Walk from / using directory descriptors. Reject symlinks at every level.
    if not path.startswith("/") or ".." in path.split("/") or not Path(path).name:
        raise ValueError("Use an absolute regular file path")
    parts = Path(path).parts[1:]
    if parts[0] in {"proc", "sys", "dev"} or Path(path).is_relative_to(ROOT):
        raise ValueError("Use ordinary files outside guard state")
    flags = os.O_DIRECTORY | os.O_PATH | os.O_NOFOLLOW
    parent = os.open("/", flags)
    try:
        for item in parts[:-1]:
            child = os.open(item, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        ref = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        try:
            if not stat.S_ISREG(os.fstat(ref).st_mode):
                raise ValueError("Unsafe file type")
            return os.open(f"/proc/self/fd/{ref}", os.O_RDONLY | os.O_NONBLOCK)
        finally:
            os.close(ref)
    finally:
        os.close(parent)


def observe(path):
    try:
        with os.fdopen(open_target(path), "rb") as source:
            before = os.fstat(source.fileno())
            if before.st_size > MAX_BYTES:
                return {"error": "oversize"}
            digest = hashlib.sha256()
            remaining = MAX_BYTES + 1
            while remaining:
                block = source.read(min(remaining, 128 * 1024))
                if not block:
                    break
                digest.update(block)
                remaining -= len(block)
            if not remaining:
                return {"error": "oversize"}
            after = os.fstat(source.fileno())
            if before.st_ctime_ns != after.st_ctime_ns or before.st_size != after.st_size:
                return {"error": "unstable"}
            return {
                "sha256": digest.hexdigest(),
                "owner": [before.st_uid, before.st_gid],
                "permissions": stat.S_IMODE(before.st_mode),
                "identity": [before.st_dev, before.st_ino],
            }
    except FileNotFoundError:
        return {"error": "missing"}
    except (NotADirectoryError, ValueError):
        return {"error": "unsafe"}
    except OSError as exc:
        return {"error": "unsafe" if exc.errno == errno.ELOOP else "unreadable"}


def classify(baseline, current):
    if "error" in current:
        return current["error"]
    return (
        "+".join(
            label
            for field, label in (
                ("sha256", "modified"),
                ("permissions", "permissions"),
                ("owner", "owner"),
                ("identity", "replaced"),
            )
            if baseline[field] != current[field]
        )
        or "ok"
    )


def event(db, name, state):
    db.execute("INSERT INTO events(stamp,name,state) VALUES (unixepoch(),?,?)", (name, state))
    db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id)-512 FROM events)")


def enroll(db, items):
    with db:
        db.execute("BEGIN IMMEDIATE")
        if len(items) + db.execute("SELECT count(*) FROM targets").fetchone()[0] > MAX_FILES:
            raise ValueError("Too many targets")
        for name, path in items:
            if not ID.fullmatch(name):
                raise ValueError("Invalid label")
            observation = observe(path)
            if "error" in observation:
                raise ValueError(f"Cannot baseline {name} ({observation['error']})")
            record = json.dumps(observation, sort_keys=True)
            db.execute(
                "INSERT INTO targets VALUES(?,?,?,?, 'ok',unixepoch())",
                (name, path, record, record),
            )
            event(db, name, "enrolled")


# Assess only recorded metadata. No second open or parsing of the watched file.
RUNTIME = frozenset(str(Path(__file__).resolve().parent / f) for f in SELF)
GUIDANCE = {
    "runtime": "A monitored KIN component changed. Verify the installed build independently before trusting it.",
    "unsafe": "A file or parent is no longer safe to follow. Verify the path and file type before opening it.",
    "owner": "Ownership changed. Check the expected user and group against a trusted installation.",
    "write_access": "Group or other users gained write permission. Review who can now change the file.",
    "read_access": "Group or other users gained read permission. Check for unintended data exposure.",
    "execution": "Execution or special permission bits were added. Verify the intended mode before use.",
    "permissions": "Access bits changed. Compare the new mode with the intended access policy.",
    "modified": "Content differs from the baseline. Check the source of the update against a trusted copy.",
    "replaced": "File identity changed. An atomic save or installation can do this. Check the change history.",
    "missing": "The file was absent. Check expected moves, deletions and mount availability.",
    "oversize": "The file exceeds the monitoring limit. Its current contents were not verified.",
    "unreadable": "Guard could not read the file. Check access and filesystem availability.",
    "unstable": "The file changed during inspection. Check for an active writer and scan again.",
}
URGENT = {"runtime", "unsafe", "owner", "write_access", "read_access", "execution"}


def assess(baseline, current, state):
    signals = state.split("+")
    if "permissions" in signals:
        added = current["permissions"] & ~baseline["permissions"]
        for mask, code in (
            (0o022, "write_access"),
            (0o044, "read_access"),
            (0o6111, "execution"),
        ):
            if added & mask:
                signals.append(code)
        if len(signals) > len(state.split("+")):
            signals.remove("permissions")
    return signals


def incident(db, name, state, signals=()):
    # Called inside the transaction that records a transition. Closing a case
    # never authorizes a baseline change.
    if state in ("restored", "accepted", "removed"):
        db.execute(
            """UPDATE incidents SET resolution=?, updated=unixepoch()
                      WHERE name=? AND resolution='open'""",
            (state, name),
        )
        db.execute("""DELETE FROM incidents WHERE resolution!='open' AND id NOT IN
            (SELECT id FROM incidents WHERE resolution!='open' ORDER BY updated DESC,id DESC LIMIT 128)""")
        return
    row = db.execute(
        "SELECT id,signals FROM incidents WHERE name=? AND resolution='open'", (name,)
    ).fetchone()
    seen = set(signals)
    if row:
        seen.update(json.loads(row["signals"]))
    severity = 2 if URGENT & seen else 1
    record = json.dumps(sorted(seen))
    if row:
        db.execute(
            """UPDATE incidents SET signals=?, severity=?, state=?, updates=updates+1,
                      updated=unixepoch() WHERE id=?""",
            (record, severity, state, row["id"]),
        )
    else:
        db.execute(
            """INSERT INTO incidents(name,started,updated,state,signals,severity)
                      VALUES(?,unixepoch(),unixepoch(),?,?,?)""",
            (name, state, record, severity),
        )


def cases(db):
    result = []
    for row in db.execute("""SELECT * FROM incidents ORDER BY (resolution='open') DESC,
        CASE WHEN resolution='open' THEN severity END DESC,updated DESC,id DESC"""):
        result.append(
            {
                k: row[k]
                for k in ("id", "name", "state", "updates", "started", "updated", "resolution")
            }
            | {
                "signals": json.loads(row["signals"]),
                "priority": "urgent" if row["severity"] == 2 else "review",
            }
        )
    return result


def investigation(status, number=None):
    items = status.get("incidents", [])
    item = (
        next((i for i in items if i["id"] == number), None)
        if number
        else next((i for i in items if i["resolution"] == "open"), None)
    )
    if not item:
        return None
    return {
        "monitor": status["monitor"],
        "incident": item,
        "checks": [GUIDANCE[s] for s in item["signals"]],
    }


def incident_view(status, command, number):
    """Bounded metadata for a single governed read. No filesystem access."""
    data = {"monitor": status["monitor"]}
    if command == "/incidents":
        page = number or 1
        items = status.get("incidents", [])
        data.update(
            page=page,
            total=len(items),
            items=[
                {
                    k: item[k]
                    for k in ("id", "name", "state", "priority", "resolution", "updates")
                }
                for item in items[(page - 1) * 6 : page * 6]
            ],
        )
    else:
        case = investigation(status, number)
        data["incident"] = case["incident"] if case else None
    return json.dumps(data, separators=(",", ":"))


def show_incidents(data):
    lines = [f"Guard · {data['monitor']} · {data['total']} incidents · page {data['page']}"]
    for i in data["items"]:
        lines.append(
            f"#{i['id']}  {i['priority']} · {i['name']} · {i['resolution']} · {i['state']} (updates {i['updates']})"
        )
    if data["page"] * 6 < data["total"]:
        lines.append(f"/incidents {data['page'] + 1} for more")
    lines.append("/incident ID for evidence · /investigate ID for local analysis")
    return "\n".join(lines)


def describe(case):
    def utc(stamp):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(stamp))

    i = case["incident"]
    return "\n".join(
        [
            f"#{i['id']} · {i['name']} · {i['resolution']} · peak priority {i['priority']}",
            f"First seen {utc(i['started'])} UTC · latest event {utc(i['updated'])} UTC",
            f"Changed observations {i['updates']} · last deviation {i['state']}",
            f"Monitor · {case['monitor']}",
            "Observed during this incident",
            *["• " + check for check in case["checks"]],
            "These observations alone do not establish the cause or prove an attack.",
        ]
    )


def notify(db):
    # Only the singleton watcher calls this. Batch across scan cycles, including
    # short-lived deviations. A failed delivery stays pending for a later retry.
    config = db.execute("SELECT enabled,attempt FROM notices WHERE id=1").fetchone()
    now = int(time.time())
    if not config["enabled"] or 0 <= now - config["attempt"] < 120:
        return
    pending = db.execute(
        """SELECT id,severity FROM incidents WHERE severity>sent
        AND resolution IN ('open','restored') AND started<=?""",
        (now - INTERVAL,),
    ).fetchall()
    if not pending:
        return
    with db:
        db.execute("UPDATE notices SET attempt=? WHERE id=1", (now,))
    urgent = sum(r["severity"] == 2 for r in pending)
    message = f"Integrity incidents · {len(pending)} new or escalated · {urgent} urgent. Review /incidents in KIN."
    try:
        subprocess.run(
            [
                "/usr/bin/notify-send",
                "--app-name=KIN",
                "--urgency=" + ("critical" if urgent else "normal"),
                "KIN Guard",
                message,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        print("Local Guard notification unavailable", flush=True)
        return
    with db:
        db.executemany(
            "UPDATE incidents SET sent=? WHERE id=?",
            [(r["severity"], r["id"]) for r in pending],
        )


def scan(db, heartbeat=False):
    changes = []
    rows = db.execute("SELECT * FROM targets").fetchall()
    for row in rows:
        result = observe(row["path"])
        encoded = json.dumps(result, sort_keys=True)
        state = classify(json.loads(row["baseline"]), result)
        with db:
            changed = db.execute(
                """UPDATE targets SET observed=?,state=?,checked=unixepoch()
                WHERE name=? AND baseline=? AND observed=? AND path=?""",
                (encoded, state, row["name"], row["baseline"], row["observed"], row["path"]),
            ).rowcount
            if not changed:
                continue
            transition = encoded != row["observed"]
            if state != "ok" and (
                transition
                or not db.execute(
                    "SELECT 1 FROM incidents WHERE name=? AND resolution='open'", (row["name"],)
                ).fetchone()
            ):
                signals = assess(json.loads(row["baseline"]), result, state)
                if row["path"] in RUNTIME:
                    signals.append("runtime")
                incident(db, row["name"], state, signals)
            if transition:
                if state == "ok":
                    incident(db, row["name"], "restored")
                label = "restored" if state == "ok" else state
                event(db, row["name"], label)
                changes.append((row["name"], label))
    if heartbeat:
        with db:
            db.execute("INSERT OR REPLACE INTO pulse VALUES(1,unixepoch())")
    return changes


def token(record):
    return hashlib.sha256(record.encode()).hexdigest()


def accept(db, name, proof):
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM targets WHERE name=?", (name,)).fetchone()
        if row is None or token(row["observed"]) != proof:
            raise ValueError("Unknown label or stale review")
        current = observe(row["path"])
        if "error" in current or current != json.loads(row["observed"]):
            raise ValueError("File unavailable or changed during review")
        db.execute(
            "UPDATE targets SET baseline=observed,state='ok',checked=unixepoch() WHERE name=?",
            (name,),
        )
        event(db, name, "accepted")
        incident(db, name, "accepted")


def summary(db):
    pulse = db.execute("SELECT stamp FROM pulse WHERE id=1").fetchone()
    active = bool(pulse and 0 <= time.time() - pulse[0] <= INTERVAL * 3)
    rows = db.execute("SELECT name,state FROM targets ORDER BY name").fetchall()
    alerts = [dict(row) for row in rows if row["state"] != "ok"]
    return {
        "monitor": "recent heartbeat" if active else "no recent heartbeat",
        "watched": len(rows),
        "open": len(alerts),
        "alerts": alerts,
    }


def snapshot(root=ROOT):
    try:
        with closing(connect(root)) as db:
            db.execute("BEGIN")
            status = summary(db)
            status["incidents"] = cases(db)
            status["notifications"] = bool(
                db.execute("SELECT enabled FROM notices WHERE id=1").fetchone()[0]
            )
            status["urgent"] = sum(
                i["priority"] == "urgent" and i["resolution"] == "open"
                for i in status["incidents"]
            )
            status["recent"] = [
                dict(row)
                for row in db.execute(
                    "SELECT stamp,name,state FROM events ORDER BY id DESC LIMIT 8"
                )
            ]
            return status
    except FileNotFoundError:
        return {"monitor": "unconfigured"}
    except (sqlite3.Error, OSError):
        return {"monitor": "unavailable"}


def report(status):
    # Stable across healthy heartbeats so a paused triage can resume.
    safe = {
        k: status[k]
        for k in ("monitor", "open", "watched", "urgent", "alerts", "recent")
        if k in status
    }
    order = {
        i["name"]: i["id"] for i in status.get("incidents", []) if i["resolution"] == "open"
    }
    if order:
        revisions = {
            i["name"]: i["updates"] for i in status["incidents"] if i["resolution"] == "open"
        }
        safe["alerts"] = [
            {**a, "incident": order[a["name"]], "revision": revisions[a["name"]]}
            for a in sorted(status["alerts"], key=lambda a: list(order).index(a["name"]))
        ]
    safe["alerts"] = safe.get("alerts", [])[:10]
    safe["recent"] = safe.get("recent", [])[:4]
    while len(encoded := json.dumps(safe, separators=(",", ":"))) > 2048:
        if safe["recent"]:
            safe["recent"].pop()
        elif safe["alerts"]:
            safe["alerts"].pop()
        else:
            raise ValueError("Invalid guard summary")
    return encoded


def watch(db, root):
    fd = os.open(root / "watch.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            for name, state in scan(db, True):
                print(json.dumps({"label": name, "state": state}), flush=True)
            notify(db)
            time.sleep(INTERVAL)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in (
        "self",
        "status",
        "scan",
        "watch",
        "start",
        "stop",
        "events",
        "incidents",
        "quiet",
        "notify",
    ):
        sub.add_parser(name)
    sub.add_parser("add").add_argument("targets", nargs="+", metavar="ID=/path")
    sub.add_parser("remove").add_argument("label")
    review = sub.add_parser("accept")
    review.add_argument("label")
    review.add_argument("token")
    args = parser.parse_args()
    action = args.action
    script = Path(__file__).resolve()
    if action == "stop":
        return subprocess.run(
            ["/usr/bin/systemctl", "--user", "stop", UNIT], check=False
        ).returncode
    if action == "start":
        unit_dir = (
            Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "systemd/user"
        )
        if (unit_dir / UNIT).is_file():
            return subprocess.run(
                ["/usr/bin/systemctl", "--user", "start", UNIT], check=False
            ).returncode
        with closing(connect(ROOT)) as db:
            if not summary(db)["watched"]:
                raise ValueError("Enroll files first")
        return subprocess.run(
            [
                "/usr/bin/systemd-run",
                "--user",
                "--collect",
                "--unit=" + UNIT,
                "--property=NoNewPrivileges=yes",
                "--property=Restart=on-failure",
                "--property=RestartSec=20s",
                "--property=UMask=0077",
                "--property=LimitCORE=0",
                "--property=Nice=10",
                "/usr/bin/python3",
                "-ISB",
                str(script),
                "watch",
            ],
            check=False,
        ).returncode
    with closing(connect(ROOT, True)) as db:
        if action in ("quiet", "notify"):
            with db:
                db.execute("UPDATE notices SET enabled=? WHERE id=1", (action == "notify",))
            print("Desktop notifications " + ("enabled" if action == "notify" else "muted"))
            return 0
        if action == "incidents":
            for item in cases(db):
                print(json.dumps(item))
            return 0
        if action == "watch":
            watch(db, ROOT)
        elif action == "self":
            enroll(
                db,
                [
                    ("kin-" + Path(f).name.replace(".", "-"), str(script.parent / f))
                    for f in SELF
                ],
            )
        elif action == "add":
            enroll(db, [tuple(item.split("=", 1)) for item in args.targets])
        elif action == "remove":
            with db:
                if not db.execute("DELETE FROM targets WHERE name=?", (args.label,)).rowcount:
                    raise ValueError("Unknown label")
                event(db, args.label, "removed")
                incident(db, args.label, "removed")
        elif action == "accept":
            accept(db, args.label, args.token)
        elif action == "scan":
            scan(db)
        elif action == "events":
            for row in db.execute(
                "SELECT stamp,name,state FROM events ORDER BY id DESC LIMIT 30"
            ):
                print(json.dumps(dict(row)))
            return 0
        if action == "status":
            for row in db.execute("SELECT * FROM targets ORDER BY name"):
                details = {k: row[k] for k in ("name", "path", "state", "checked")}
                if row["state"] != "ok":
                    details.update(
                        baseline=json.loads(row["baseline"]),
                        observed=json.loads(row["observed"]),
                        token=token(row["observed"]),
                    )
                print(json.dumps(details))
        result = summary(db)
        result["notifications"] = bool(
            db.execute("SELECT enabled FROM notices WHERE id=1").fetchone()[0]
        )
        print(json.dumps(result))
        return 2 if action == "scan" and result["open"] else 0


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (sqlite3.Error, ValueError, OSError) as exc:
        sys.exit("Guard command failed " + ascii(str(exc)))
