"""Line protocol between the trusted KIN terminal and its local agent."""

import argparse
import json
import os
import secrets
import select
import sqlite3
import stat
import sys
import time
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path

import guard
import jobs
import learning
import shield
from authority import Grants
from kin_agent import GATE, KinAgent, LocalModel
from memory import Library, checked
from sandbox import decide, inference
from semantic import Encoder
from skills import Runner, catalog
from workspace import Workspace


def send(**message):
    print(json.dumps(message), flush=True)


def receive():
    line = sys.stdin.readline(32768)
    if not line:
        raise EOFError
    return json.loads(line)


def snapshots(specs):
    reports = {}
    for spec in specs:
        key, sep, path = spec.partition("=")
        if (
            not sep
            or not os.path.isabs(path)
            or checked(key) in ("demo", "integrity")
            or shield.sensitive(key)
            or key in reports
            or len(reports) >= 16
        ):
            raise ValueError("Use a unique ID and absolute report path")
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("Only regular report files are supported")
            body = source.read(8193).decode("utf-8")
            if len(body) > 2048 or not body or "\x00" in body:
                raise ValueError("Use a text report of 1–2048 characters")
            reports[key] = body
    return reports


class Console:
    def __init__(
        self,
        library,
        model,
        persist=False,
        readonly=False,
        reports=None,
        skills=None,
        monitor=None,
        project=None,
        allow_edits=False,
        allow_tests=False,
        encoder=None,
    ):
        if (allow_edits or allow_tests) and not project or allow_edits and readonly:
            raise ValueError("Check --workspace, --allow-edits and --read-only")
        self.encoder = encoder
        self.project = project
        self.allow_edits = allow_edits
        self.allow_tests = allow_tests
        self.library = library
        self.reports = dict(reports or {})
        self.monitor = monitor
        if monitor is not None:
            self.reports["integrity"] = guard.report(monitor())
        self.model = model
        self.persist = persist
        self.readonly = readonly
        self.skills = catalog([]) if skills is None else skills
        self.agents = {}
        self.progress = None

    def approve(self, name, text):
        nonce = secrets.token_hex(16)
        send(thread=name, review=text, nonce=nonce, persistent=self.persist)
        return receive() == {"approve": nonce}

    def agent(self, name):
        if name not in self.agents:
            self.agents[name] = KinAgent(
                self.model,
                library=self.library,
                encoder=self.encoder,
                thread=name,
                reports={
                    "demo": "Sample validation accuracy is 87 percent.",
                    **(self.reports if name == "main" else {}),
                },
                grants=Grants(
                    frozenset({"demo"} | (set(self.reports) if name == "main" else set())),
                    not self.readonly,
                    True,
                    project=name == "main" and self.project is not None,
                    draft=name == "main" and self.allow_edits,
                    tests=name == "main" and self.allow_tests,
                ),
                project=self.project if name == "main" else None,
                max_steps=8,
                approve=None if self.readonly else lambda text: self.approve(name, text),
            )
        return self.agents[name]

    def inspect_guard(self, agent, prompt):
        if agent.thread != "main" or not self.monitor:
            return "Integrity incidents are available in main."
        command, _, arg = prompt.partition(" ")
        if arg and (len(arg) > 18 or not arg.isascii() or not arg.isdecimal() or int(arg) < 1):
            return "Use /incidents [page], /incident [ID] or /investigate [ID]."
        if not agent._lock.acquire(blocking=False):
            raise RuntimeError("Another turn is active")
        try:
            number = int(arg) if arg else None
            view = guard.incident_view(self.monitor(), command, number)
            result = agent._dispatch(
                {"name": "read_report", "arguments": '{"id":"integrity"}'}, integrity_view=view
            )
            if "untrusted_report" not in result:
                return "Incident access denied."
            data = json.loads(result["untrusted_report"])
            if command == "/incidents":
                return guard.show_incidents(data)
            item = data["incident"]
            if not item:
                return f"Guard · {data['monitor']} · No matching incident. Use /incidents for history."
            data["checks"] = [guard.GUIDANCE[s] for s in item["signals"]]
            facts = guard.describe(data)
            if command == "/incident":
                return facts
            try:
                text = Runner(agent, self.skills).ask(
                    "Explain the user data risk and one plausible benign cause for this integrity incident. Respect its resolution. Suggest a read-only verification. Never give shell commands, recommend accepting a baseline or claim an attack is confirmed.",
                    data,
                )
            except (RuntimeError, ValueError, OSError):
                text = None
            if not agent.active:
                return "Session expired or revoked."
            if view != guard.incident_view(self.monitor(), command, number):
                return "Guard observations changed during analysis. Use /incidents to refresh."
            if not text:
                return facts + "\nModel analysis unavailable. Use /incident to refresh."
            return facts + "\n\nKin’s interpretation · verify independently\n" + text
        finally:
            agent._lock.release()

    def handle(self, name, prompt):
        checked(name)
        if name not in self.library.names():
            self.library.append(name, "thread", "")
        agent = self.agent(name)
        lib = self.library
        if shield.sensitive(prompt):
            agent.signal("input", "credential-like input blocked")
            return shield.BLOCKED
        if prompt == "/security":
            rows = lib.db.execute(
                "SELECT stamp,body FROM items WHERE thread=? AND kind='security' ORDER BY id DESC LIMIT 20",
                (name,),
            ).fetchall()
            return (
                "\n".join(
                    [
                        f"Model safety · {name} · latest decisions (UTC)",
                        *[f"{stamp} · " + " · ".join(json.loads(body)) for stamp, body in rows],
                    ]
                )
                if rows
                else "No recorded security findings in this thread."
            )
        if prompt.partition(" ")[0] in {"/incidents", "/investigate", "/incident"}:
            return self.inspect_guard(agent, prompt)
        if self.monitor and name == "main":
            agent._reports["integrity"] = guard.report(self.monitor())
        if prompt.partition(" ")[0] in {
            "/files",
            "/read",
            "/find",
            "/test",
            "/diff",
            "/apply",
            "/discard",
        }:
            return agent.project_command(prompt)
        if prompt == "/jobs" or prompt.startswith("/job "):
            if name != "main" or not agent.active:
                return "Job history requires an active main session."
            return jobs.inspect_jobs(None if prompt == "/jobs" else checked(prompt[5:].strip()))
        if prompt.partition(" ")[0] == "/screen":
            report = prompt.partition(" ")[2].strip()
            if not report:
                return "Use /screen REPORT to check one delegated report without inference."
            result = agent._dispatch(
                {"name": "read_report", "arguments": json.dumps({"id": report})}, screen=True
            )
            if result.get("denied"):
                return "Screening denied. Check /status."
            return (
                "\n".join(result["findings"])
                or "No matching patterns. Treat the report as untrusted."
            )
        if prompt == "/alerts":
            if name != "main" or not self.monitor:
                return "Integrity alerts are available in main."
            verdict = agent._dispatch(
                {"name": "read_report", "arguments": '{"id":"integrity"}'}
            )
            if "untrusted_report" not in verdict:
                return "Alert access denied."
            data = json.loads(verdict["untrusted_report"])
            lines = [
                f"Guard · {data['monitor']} · {data.get('watched', 0)} watched · {data.get('open', 0)} open"
            ]
            if data.get("urgent"):
                lines.append(
                    f"{data['urgent']} urgent · /incident for the highest priority evidence"
                )
            for item in data["alerts"]:
                tag = f"#{item['incident']} " if "incident" in item else ""
                lines.append(tag + item["name"] + "   " + item["state"])
            lines.append("/incidents for history · /investigate for the top open incident")
            if data["recent"]:
                lines.append("Recent events (UTC)")
                lines.extend(
                    f"{time.strftime('%Y-%m-%d %H-%M-%S', time.gmtime(item['stamp']))}   {item['name']}   {item['state']}"
                    for item in data["recent"]
                )
            lines.append("/run triage integrity to review this summary")
            return "\n".join(lines)
        if not prompt:
            return ""
        if prompt.partition(" ")[0] in {
            *learning.COMMANDS,
            "/suggest",
            "/recall",
            "/solve",
            "/skills",
            "/plan",
            "/run",
            "/resume",
            "/step",
            "/cancel",
        }:
            return Runner(agent, self.skills, self.progress).handle(
                prompt, readonly=self.readonly
            )
        if prompt.startswith("/search "):
            query = prompt.partition(" ")[2].strip()
            result = agent._dispatch(
                {"name": "search_memory", "arguments": json.dumps({"query": query})}
            )
            if result.get("denied"):
                return "Search denied. Check /audit, session and query (1–128 bytes)."
            return (
                "\n".join(
                    f"{hit['id']}  {hit['kind']}  {hit['excerpt']}"
                    for hit in result["untrusted_matches"]
                )
                or "No matches."
            )
        if prompt == "/status":
            return json.dumps(
                {
                    "profile": lib.profile,
                    "identity": asdict(agent.identity),
                    "active": agent.active,
                    "reports": sorted(agent.grants.report_ids),
                    "note_review": agent.grants.review_notes,
                    "recall": agent.grants.recall,
                    "semantic": self.encoder is not None,
                    "persistent": self.persist,
                    "workspace": agent.grants.project,
                    "drafts": agent.grants.draft,
                    "tests": agent.grants.tests,
                }
            )
        if prompt == "/notes":
            return (
                "\n".join(
                    f"{key}  " + ("[withheld]" if shield.sensitive(text) else text)
                    for key, text in lib.entries(name, "note")
                )
                or "No notes."
            )
        if prompt == "/audit":
            return (
                "\n".join(f"{key}  {text}" for key, text in lib.entries(name, "audit", 20))
                or "No events."
            )
        if prompt == "/revoke":
            agent.revoke()
            return "Revoked. Use /renew for a new session."
        if prompt == "/renew":
            agent.revoke()
            del self.agents[name]
            self.agent(name)
            return "New session started."
        if prompt.startswith("/forget "):
            key = int(prompt.split(" ", 1)[1])
            if not lib.forget(name, key):
                return "No such note."
            agent.revoke()
            del self.agents[name]
            # Forgetting must not silently renew revoked or expired authority.
            self.agent(name).revoke()
            if self.encoder:
                self.encoder.clear()
            return "Note removed. Chat history may mention it. Use /renew to continue."
        if prompt == "/clear " + name:
            agent.revoke()
            lib.clear(name)
            if self.encoder:
                self.encoder.clear()
            return "Thread cleared and revoked. Use /renew to continue."
        if prompt.startswith("/"):
            return "Unknown command. Ctrl-P opens commands. /forget ID deletes a note. /clear NAME erases this thread."
        return agent.chat(prompt)

    def serve(self):
        self.progress = send
        previous = None
        while True:
            if self.monitor:
                state = self.monitor()
                indicator = {
                    "monitor": state["monitor"],
                    "open": state.get("open", 0),
                    "urgent": state.get("urgent", 0),
                    "watched": state.get("watched", 0),
                }
                if indicator != previous:
                    send(guard=indicator)
                    previous = indicator
                if not select.select([sys.stdin], [], [], 3)[0]:
                    continue
            request = receive()
            name = checked(request["thread"])
            prompt = request["prompt"]
            try:
                reply = self.handle(name, prompt)
                history = [
                    pair
                    for _, body in self.library.entries(name, "turn")
                    if not shield.sensitive(pair := json.loads(body))
                ]
                suggestion = None
                if (
                    prompt
                    and not prompt.startswith("/")
                    and history
                    and history[-1] == [prompt, reply[:4096]]
                ):
                    suggestion = learning.suggest(self.agent(name), self.skills, prompt)
                send(
                    suggestion=suggestion,
                    thread=name,
                    names=self.library.names(),
                    history=history,
                    reply=reply,
                    active=self.agent(name).active,
                )
            except (
                ValueError,
                RuntimeError,
                OSError,
                KeyError,
                TypeError,
                OverflowError,
                sqlite3.Error,
            ) as exc:
                send(thread=name, reply=f"Stopped ({type(exc).__name__}). Check /audit.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--persist", action="store_true")
    parser.add_argument("--semantic", action="store_true")
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--report", action="append", default=[])
    parser.add_argument("--skill", action="append", default=[])
    parser.add_argument("--workspace")
    parser.add_argument("--allow-edits", action="store_true")
    parser.add_argument("--allow-tests", action="store_true")
    args = parser.parse_args()
    project = Workspace(args.workspace) if args.workspace else None
    skills = catalog(args.skill)
    reports = snapshots(args.report)
    lib = Library(Path.home() / ".local/state/kin-agent" if args.persist else None)
    with ExitStack() as stack:
        encoder = (
            Encoder(*stack.enter_context(inference(embedding=True))) if args.semantic else None
        )
        model, path = stack.enter_context(inference())
        app = Console(
            lib,
            LocalModel(model, path),
            args.persist,
            args.read_only,
            reports,
            skills,
            guard.snapshot,
            project,
            args.allow_edits,
            args.allow_tests,
            encoder,
        )
        agent = app.agent("main")
        result = decide(
            GATE, agent._session.envelope({"name": "read_report", "arguments": '{"id":"demo"}'})
        )
        if result != {
            "session": agent.identity.session,
            "proposal": {"decision": "read", "id": "demo"},
        }:
            raise RuntimeError("Governor check failed")
        send(ready=model, names=lib.names())
        try:
            app.serve()
        except (EOFError, BrokenPipeError):
            pass


if __name__ == "__main__":
    main()
