"""Thread-local, reviewed analysis procedures. Only host commands reach this module."""

import json
import re
import secrets
import time
from dataclasses import dataclass

import sandbox
from kin_agent import GATE, Event
from memory import checked
from skills import Skill, digest

COMMANDS = {"/dismiss", "/learn", "/refine", "/rollback", "/unlearn", "/adopt", "/skill"}


@dataclass(frozen=True)
class Review:
    token: str
    expires: float
    base: int
    change: str
    fingerprint: str


def snapshot(lib, thread):
    rows = lib.entries(thread, "skills", 1)
    if rows:
        return rows[0][0], json.loads(rows[0][1])
    marker = lib.entries(thread, "thread", 1)
    return (marker[0][0] if marker else 0), {}


def decode(item):
    return Skill(item["description"], tuple(item["steps"]))


def describe(name, item):
    skill = decode(item)
    return "\n".join(
        [
            f"{name} v{item['version']} · {skill.description}",
            *(["Keywords · " + ", ".join(item["keywords"])] if item.get("keywords") else []),
            *[f"{i}. {step}" for i, step in enumerate(skill.steps, 1)],
        ]
    )


def generate(runner, steps, feedback):
    answer = runner.ask(
        'Design a reusable report analysis procedure. Generalize the steps using the feedback. Remove personal details, concrete values and report identifiers. Output only a JSON object with "description" (one short string) and "steps" (array of 1 to 5 short strings).',
        {"steps": steps, "feedback": feedback},
        schema={
            "type": "object",
            "properties": {
                "description": {"type": "string"},
                "steps": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 5,
                },
            },
            "required": ["description", "steps"],
            "additionalProperties": False,
        },
    )
    if answer.startswith("```") and answer.endswith("```"):
        answer = answer.partition("\n")[2][:-3]
    item = json.loads(answer)
    if (
        not isinstance(item, dict)
        or set(item) != {"description", "steps"}
        or not isinstance(item["steps"], list)
    ):
        raise ValueError("Invalid skill proposal")
    decode(item)
    return item


def approve(agent, token):
    pending = agent.skill_review
    agent.skill_review = None
    if not pending or token != pending.token or time.monotonic() >= pending.expires:
        return "Invalid or expired review. Preview again."
    session = agent._session
    change = json.loads(pending.change)
    name = change["name"]
    args = {"digest": pending.fingerprint}
    request = session.envelope({"name": "store_skill", "arguments": json.dumps(args)})
    request["reviewed_skill"] = pending.fingerprint
    result = sandbox.decide(GATE, request)
    if result != {
        "session": agent.identity.session,
        "proposal": {"decision": "store_skill", **args},
    }:
        return "Skill change denied."
    lib = agent._library
    with session.lock, lib.db:
        lib.db.execute("BEGIN IMMEDIATE")
        base, book = snapshot(lib, agent.thread)
        if (
            not agent.active
            or time.monotonic() >= pending.expires
            or base != pending.base
            or digest([agent.identity.session, agent.thread, base, change])
            != pending.fingerprint
        ):
            return "Session or skills changed. Preview again."
        if change["item"] is None:
            del book[name]
            outcome = "removed"
        else:
            book[name] = [change["item"], *book.get(name, [])[:2]]
            outcome = "saved"
        lib.append_many(
            agent.thread,
            [
                ("skills", json.dumps(book)),
                (
                    "audit",
                    json.dumps(
                        [agent.identity.session, "skill", outcome, name, pending.fingerprint]
                    ),
                ),
            ],
        )
        agent._events.append(Event("skill", outcome))
    return f"Skill {name} {outcome} in this thread."


def handle(runner, command, spec, readonly, *, completed=None):
    agent = runner.agent
    if command != "/skill" and readonly:
        return "Skill changes disabled in read-only mode."
    if command == "/dismiss":
        agent.skill_review = None
        return "Skill preview discarded."
    if command == "/adopt":
        return approve(agent, spec)
    base, book = snapshot(runner.lib, runner.thread)
    name, _, feedback = spec.strip().partition(" ")
    if not name and not completed:
        return "After completing a plan, use /learn NAME [feedback]. For an existing skill use /skill NAME, /refine NAME feedback, /rollback NAME or /unlearn NAME."
    if not completed:
        checked(name)
    if name in runner.skills or name == "auto":
        return "Built-in and file skills are reserved. Choose a different name."
    versions = book.get(name, [])
    if command != "/learn" and not versions:
        return "Unknown learned skill. Use /skills."
    if command == "/skill":
        return describe(name, versions[0])
    agent.skill_review = None
    if len(feedback) > 320 or (feedback and not feedback.isprintable()):
        return "Use up to 320 printable characters."
    if command == "/learn":
        if versions or len(book) >= 16:
            return "Name in use or 16 skills reached. Use /refine or /unlearn."
        plan = completed or runner.load()
        if not plan or len(plan["results"]) != len(plan["steps"]):
            return "Complete a plan first."
        item = generate(runner, plan["steps"], feedback)
        if completed:
            # Generalization can remove the original task vocabulary. Show all
            # proposed keywords in the same review as the generated steps.
            item["keywords"] = sorted(
                w for w in terms(plan["goal"]) if w.isalpha() and len(w) <= 24
            )[:8]
            words = [
                w
                for w in re.findall("[a-z]{3,}", item["description"].lower())
                if w not in FILLER
            ]
            stem = "-".join(words[:3])[:35].strip("-") or "procedure"
            name = next(
                candidate
                for i in range(len(book) + len(runner.skills) + 3)
                if (candidate := stem if i == 0 else f"{stem}-{i}") not in book
                and candidate not in runner.skills
                and candidate != "auto"
            )
    elif command == "/refine":
        if not feedback:
            return "Use /refine NAME feedback."
        steps = list(versions[0]["steps"])
        selector, _, text = feedback.partition(" ")
        if selector.startswith("#"):
            if selector not in {f"#{i + 1}" for i in range(len(steps))} or not text.strip():
                return "Use /refine NAME #1 replacement instruction."
            steps[int(selector[1:]) - 1] = text
        elif len(steps) < 5:
            steps.append(feedback)
        else:
            return "Five steps reached. Use /refine NAME #1 replacement instruction."
        item = {**versions[0], "steps": steps}
    elif command == "/rollback":
        if len(versions) < 2:
            return "No earlier version."
        item = dict(versions[1])
    elif command == "/unlearn":
        item = None
    else:
        raise ValueError("Unknown skill operation")
    if item:
        decode(item)
        item["version"] = 1 + versions[0]["version"] if versions else 1
        preview = (
            "Review each step. Use /dismiss if any step or keyword is sensitive.\n"
            + describe(name, item)
        )
    else:
        preview = f"Remove all saved versions of {name}? Existing plans and history remain."
    change = {"name": name, "item": item}
    fingerprint = digest([agent.identity.session, runner.thread, base, change])
    token = secrets.token_hex(8)
    with agent._session.lock:
        if not agent.active:
            return "Session ended."
        agent.skill_review = Review(
            token, time.monotonic() + 120, base, json.dumps(change), fingerprint
        )
    return preview + "\nConfirm within 2 minutes using /adopt " + token


# Common request words are weak evidence. Avoid fuzzy substring matches on secrets.
FILLER = frozenset(
    """
a an and are as at be by can could did do does for from have help how i in into is it
kin like me my of on or our please report reports should that the their these this to
use using want we what when where which will with would you your check review analyze
analysis show give make need explain evaluate identify assess determine provide create about find read summarize tell look step steps skill skills
""".strip().split()
)


def terms(text):
    return {
        word
        for word in re.findall(r"[^\W_]+", text.casefold())
        if 2 <= len(word) <= 40 and word not in FILLER and not word.isdecimal()
    }


@dataclass(frozen=True)
class Match:
    name: str
    version: int
    description: str
    words: tuple[str, ...]
    score: int

    def hint(self):
        return f"{self.name} v{self.version} · {self.description}\nMatched {', '.join(self.words[:5])} · /skill {self.name} · /plan {self.name} REPORT"


def rank(book, reserved, query):
    words = terms(query)
    if not words:
        return []
    matches = []
    for name, versions in book.items():
        if name in reserved or name == "auto":
            continue
        checked(name)
        item = versions[0]
        skill = decode(item)
        title = terms(name)
        summary = terms(skill.description)
        detail = terms(" ".join(skill.steps))
        tags = set(item.get("keywords", []))
        common = words & (title | summary | detail | tags)
        if not common:
            continue
        exact = bool(title) and title <= words
        score = (
            6 * int(exact)
            + 3 * len(common & tags)
            + 3 * len(common & title)
            + 2 * len(common & summary)
            + len(common & detail)
        )
        matches.append(
            Match(name, item["version"], skill.description, tuple(sorted(common)), score)
        )
    return sorted(matches, key=lambda m: (-m.score, m.name))


def confident(matches):
    if not matches or matches[0].score < 3:
        return None
    if len(matches) > 1 and matches[0].score == matches[1].score:
        return None
    return matches[0]


def related(agent, book, reserved, query):
    lexical = rank(book, reserved, query)
    if (
        not agent._encoder
        or not agent.grants.recall
        or not agent.active
        or confident(lexical)
        or not terms(query)
    ):
        return lexical
    candidates = [
        (checked(k), vs[0]) for k, vs in book.items() if k not in reserved and k != "auto"
    ]
    docs = [decode(item).description for _, item in candidates]
    try:
        scores = agent._encoder.similarities(query, docs, lambda: agent.active)
    except RuntimeError:
        return lexical
    ordered = sorted(zip(scores, candidates, strict=True), key=lambda pair: -pair[0])
    if (
        not ordered
        or ordered[0][0] < 0.66
        or (len(ordered) > 1 and ordered[0][0] - ordered[1][0] < 0.04)
    ):
        return lexical
    _, (name, item) = ordered[0]
    hit = Match(
        name,
        item["version"],
        item["description"],
        ("by meaning",),
        max(3, lexical[0].score + 1 if lexical else 3),
    )
    return [hit, *[m for m in lexical if m.name != name]]


def suggest(agent, reserved, query):
    if not agent.active or not agent.grants.recall:
        return None
    _, book = snapshot(agent._library, agent.thread)
    match = confident(related(agent, book, reserved, query))
    if match and agent.active:
        return {"name": match.name, "text": match.hint()}
    return None
