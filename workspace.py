"""An explicit source snapshot and in-memory edits. Only a host command can publish."""

import difflib
import hashlib
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from pathlib import Path

import shield

EXTENSIONS = {
    ".py",
    ".rs",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".css",
    ".html",
    ".md",
    ".go",
    ".java",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".sh",
    ".sql",
    ".rb",
    ".swift",
    ".kt",
}
EXCLUDED = {
    "target",
    "node_modules",
    "build",
    "dist",
    "vendor",
    "venv",
    "__pycache__",
    "coverage",
    "out",
}
SENSITIVE = re.compile(
    r"secret|credential|private[_-]?key|passw(or)?d|api[_-]?key|auth[_-]?token", re.IGNORECASE
)
COMPONENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_. -]*")
MAX_FILE = 128 * 1024
MAX_TREE = 4 * 1024 * 1024
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


@contextmanager
def directory(path):
    parent = os.open("/", DIRECTORY)
    try:
        for part in path.parts[1:]:
            if part == "..":
                raise ValueError("Invalid directory")
            child = os.open(part, DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        yield parent
    finally:
        os.close(parent)


def revision(meta):
    return (
        meta.st_dev,
        meta.st_ino,
        meta.st_ctime_ns,
        meta.st_size,
        meta.st_uid,
        meta.st_gid,
        meta.st_mode,
    )


def read_at(parent, name):
    ref = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(ref)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE:
            raise ValueError("Expected one regular text file")
        with open(f"/proc/self/fd/{ref}", "rb") as f:
            raw = f.read(MAX_FILE + 1)
            if len(raw) > MAX_FILE or revision(info) != revision(os.fstat(f.fileno())):
                raise ValueError("File changed during read")
            text = raw.decode()
            if "\0" in text or "PRIVATE KEY-----" in text or shield.sensitive(text):
                raise ValueError("Excluded content")
            return text, revision(info)
    finally:
        os.close(ref)


def escaped(text):
    return json.dumps(text, ensure_ascii=True)[1:-1]


class Workspace:
    def __init__(self, root):
        self.root = Path(root)
        if (
            not self.root.is_absolute()
            or len(self.root.parts) < 3
            or self.root == Path.home()
            or self.root.parts[1] in {"etc", "proc", "sys", "dev", "usr", "boot", "root", "run"}
            or ".." in self.root.parts
        ):
            raise ValueError("Select a dedicated absolute project directory")
        self.base = {}
        self.versions = {}
        self.drafts = {}
        self.review = None
        self.total = 0
        self.visited = 0
        with directory(self.root) as fd:
            self._visit(fd, "", 0)
        if not self.base:
            raise ValueError("No supported project files found")

    def _visit(self, fd, prefix, depth):
        if depth > 10:
            return
        with os.scandir(fd) as stream:
            for entry in stream:
                self.visited += 1
                if self.visited > 10000:
                    raise ValueError("Select a smaller project")
                name = entry.name
                key = prefix + name
                if (
                    len(key) > 200
                    or not COMPONENT.fullmatch(name)
                    or name in EXCLUDED
                    or SENSITIVE.search(name)
                    or shield.sensitive(name)
                ):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(name, DIRECTORY, dir_fd=fd)
                    try:
                        self._visit(child, key + "/", depth + 1)
                    finally:
                        os.close(child)
                elif Path(name).suffix.lower() in EXTENSIONS and entry.is_file(
                    follow_symlinks=False
                ):
                    try:
                        text, metadata = read_at(fd, name)
                    except (OSError, ValueError):
                        continue
                    self.total += metadata[3]
                    if len(self.base) >= 256 or self.total > MAX_TREE:
                        raise ValueError("Use a smaller workspace (256 files or 4 MiB)")
                    self.base[key] = text
                    self.versions[key] = metadata

    def reset(self):
        self.drafts.clear()
        self.review = None

    def snapshot(self):
        return self.base | self.drafts

    def perform(self, action, args):
        files = self.snapshot()
        if action == "list_files":
            names = sorted(files)
            return {"files": names, "drafts": sorted(self.drafts)}
        if action == "search_files":
            hits = []
            for name, body in sorted(files.items()):
                for n, line in enumerate(body.splitlines(), 1):
                    if args["query"].casefold() in line.casefold():
                        hits.append([name, n, line[:150]])
                        if len(hits) == 8:
                            return {"untrusted_matches": hits, "limited": True}
            return {"untrusted_matches": hits}
        path = args["path"]
        text = files[path]
        if action == "read_file":
            start = args.get("start", 1)
            lines = text.splitlines(keepends=True)
            if type(start) is not int or not 1 <= start <= max(1, len(lines)):
                raise ValueError("Invalid start line")
            body = "".join(lines[start - 1 :])
            return {
                "path": path,
                "start": start,
                "untrusted_source": body[:2048],
                "truncated": len(body) > 2048,
            }
        if action != "stage_edit":
            raise ValueError("Unsupported workspace action")
        old, new = args["old"], args["new"]
        if not old or text.count(old) != 1:
            return {"error": "Provide an exact unique old substring."}
        if any(not c.isprintable() and c not in "\n\t" for c in new):
            raise ValueError("Unsupported edit characters")
        updated = text.replace(old, new, 1)
        if len(updated.encode()) > MAX_FILE or updated == text or shield.sensitive(updated):
            raise ValueError("No valid change")
        self.review = None
        if updated == self.base[path]:
            self.drafts.pop(path, None)
        else:
            self.drafts[path] = updated
        return {"draft": path, "published": False, "success": True}

    def preview(self, path, session):
        self.review = None
        if not path:
            if len(self.drafts) != 1:
                return "Drafts · " + (", ".join(sorted(self.drafts)) or "none")
            path = next(iter(self.drafts))
        if path not in self.drafts:
            return "No draft for that path."
        before = self.base[path]
        after = self.drafts[path]

        def lines(s):
            return [escaped(line) + "\n" for line in s.splitlines(keepends=True)]

        diff = "".join(
            difflib.unified_diff(lines(before), lines(after), "a/" + path, "b/" + path)
        )
        if len(diff) > 10000:
            return "Diff exceeds review limit. Discard and stage a smaller edit."
        token = secrets.token_hex(12)
        digest = hashlib.sha256(after.encode()).hexdigest()
        self.review = (session, path, token, digest, time.monotonic() + 120)
        return (
            f"Escaped diff · {path}\n{diff}\nApply once within 120 seconds using /apply {token}"
        )

    def consume(self, session, token):
        ticket, self.review = self.review, None
        if ticket is None:
            raise ValueError("Preview a diff first")
        owner, path, challenge, digest, expiry = ticket
        if owner != session or token != challenge or time.monotonic() >= expiry:
            raise ValueError("Invalid review")
        return path, digest, expiry

    def publish(self, path, digest, active):
        data = self.drafts[path].encode()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Stale draft")
        dest = self.root / path
        with directory(dest.parent) as fd:

            def verify():
                old, meta = read_at(fd, dest.name)
                if meta != self.versions[path] or old != self.base[path]:
                    raise ValueError("Workspace changed")
                if os.listxattr(f"/proc/self/fd/{fd}/{dest.name}", follow_symlinks=False):
                    raise PermissionError("Extended attributes require manual review")
                if meta[4] != os.geteuid() or meta[6] & 0o7022 or not meta[6] & 0o200:
                    raise PermissionError("Unsupported ownership or mode")
                return meta

            meta = verify()
            temp = ".kin-" + secrets.token_hex(16)
            out = os.open(
                temp, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd
            )
            try:
                with os.fdopen(out, "wb") as target:
                    target.write(data)
                    target.flush()
                    if os.fstat(target.fileno()).st_gid != meta[5]:
                        os.fchown(target.fileno(), -1, meta[5])
                    os.fchmod(target.fileno(), stat.S_IMODE(meta[6]))
                    os.fsync(target.fileno())
                verify()
                if not active():
                    raise PermissionError("Session no longer active")
                os.replace(temp, dest.name, src_dir_fd=fd, dst_dir_fd=fd)
                self.base[path] = self.drafts.pop(path)
                self.versions[path] = revision(
                    os.stat(dest.name, dir_fd=fd, follow_symlinks=False)
                )
            finally:
                try:
                    os.unlink(temp, dir_fd=fd)
                except FileNotFoundError:
                    pass


def tools(edit, tests):
    definitions = [
        ("list_files", "List delegated project files and in-memory drafts.", ()),
        (
            "read_file",
            "Read source by relative path. Optional start is a 1-based line number.",
            ("path", "start"),
        ),
        ("search_files", "Find literal text in project sources.", ("query",)),
    ]
    if edit:
        definitions.append(
            (
                "stage_edit",
                "Replace a unique exact substring in a draft only. The user reviews and applies it separately.",
                ("path", "old", "new"),
            )
        )
    if tests:
        definitions.append(
            ("run_tests", "Run Python unittest discovery in the isolated draft snapshot.", ())
        )
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": desc,
                "parameters": {
                    "type": "object",
                    "properties": {
                        k: {"type": "integer" if k == "start" else "string"} for k in fields
                    },
                    "required": [k for k in fields if k != "start"],
                    "additionalProperties": False,
                },
            },
        }
        for name, desc, fields in definitions
    ]
