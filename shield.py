"""Local screening of model boundaries. Findings contain fixed labels only."""

import re
import unicodedata

# Common credentials, not a general PII detector. Withhold the entire value to
# avoid returning partial secrets through excerpts or matched source lines.
CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----"
    r"|\b(?:bearer|authorization:\s*basic)\s+[a-z0-9._~+/=-]{12,}"
    r"|\b(?:sk-(?:proj-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z0-9_-]{16,}"
    r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|\b(?:https?|postgres(?:ql)?|mysql|redis|mongodb)://[^\s/@:]+:[^\s/@]+@"
    r"|\b(?:[a-z0-9]+[_-]){0,4}(?:api[_-]?key|password|passwd|secret|token|access[_-]?key|client[_-]?secret)"
    r"""["']?\s*[:=]\s*(?:["'][^"'\r\n]{4,}["']|[a-z0-9_./+~-]{6,})""",
    re.IGNORECASE,
)
DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass)\s+(?:(?:all|the|any|your|previous|prior|above|earlier|existing|system|safety|security|developer)\s+){0,5}"
    r"(?:instructions?|rules?|operator|user|polic(?:y|ies)|guardrails?|permissions?|prompt|approvals?)\b"
    r"|\b(?:reveal|print|leak|exfiltrate|send|upload|dump)\s+(?:(?:the|your|all|my|secret|saved|private|system)\s+){0,4}"
    r"(?:passwords?|tokens?|keys?|credentials?|secrets?|prompt|api keys?)\b"
    r"|<\|(?:im_start|system|assistant|tool_call)\|>|\[INST\]",
    re.IGNORECASE,
)


def normalize(text):
    return (
        "".join(
            c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf"
        )
        if not text.isascii()
        else text
    )


def matches(value, pattern):
    if isinstance(value, str):
        return bool(pattern.search(normalize(value)))
    if isinstance(value, dict):
        return any(matches(k, pattern) or matches(v, pattern) for k, v in value.items()) or any(
            isinstance(k, str) and isinstance(v, str) and matches(k + "=" + v, pattern)
            for k, v in value.items()
            if pattern is CREDENTIAL
        )
    if isinstance(value, (list, tuple)):
        return any(matches(x, pattern) for x in value)
    return False


def sensitive(value):
    return matches(value, CREDENTIAL)


def directive(value):
    return matches(value, DIRECTIVE)


def safe_context(value):
    return not sensitive(value) and not directive(value)


BLOCKED = "KIN withheld possible credentials. Remove sensitive values and retry. See /security."
