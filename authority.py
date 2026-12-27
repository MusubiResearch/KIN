"""Host-owned session policy. No policy field is accepted from model messages."""

import os
import re
import secrets
import socket
import time
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True, slots=True)
class Identity:
    session: str
    uid: int
    pid: int
    device: str
    agent: str = "kin"


@dataclass(frozen=True, slots=True)
class Grants:
    report_ids: frozenset[str] = frozenset()
    review_notes: bool = False
    recall: bool = False
    project: bool = False
    draft: bool = False
    tests: bool = False

    def __post_init__(self):
        if not all(type(value) is bool for value in (self.project, self.draft, self.tests)) or (
            (self.draft or self.tests) and not self.project
        ):
            raise ValueError("Invalid workspace grant")
        if (
            type(self.recall) is not bool
            or type(self.review_notes) is not bool
            or type(self.report_ids) is not frozenset
        ):
            raise TypeError("Use immutable report IDs and an explicit boolean")
        if len(self.report_ids) > 128 or any(
            not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", key)
            for key in self.report_ids
        ):
            raise ValueError("Invalid report scope")


class Session:
    def __init__(self, grants: Grants, ttl_seconds: int):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400:
            raise ValueError("Session lifetime must be 1–86400 seconds")
        self.identity = Identity(
            secrets.token_hex(16), os.geteuid(), os.getpid(), socket.gethostname()
        )
        self.grants = grants
        self.deadline = time.monotonic() + ttl_seconds
        self.lock = Lock()
        self.revoked = False

    def active(self):
        # Host commits check this under lock. An approval never holds that lock.
        return (
            not self.revoked
            and os.geteuid() == self.identity.uid
            and os.getpid() == self.identity.pid
            and time.monotonic() < self.deadline
        )

    def envelope(self, function):
        return {
            "session": self.identity.session,
            "reports": sorted(self.grants.report_ids),
            "review_notes": self.grants.review_notes,
            "recall": self.grants.recall,
            "project": {
                "read": self.grants.project,
                "draft": self.grants.draft,
                "tests": self.grants.tests,
            },
            "call": function,
        }
