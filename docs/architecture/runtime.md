# Runtime and trust boundaries

```text
Operator → CLI / desktop / TUI → Python session and tool dispatcher
                                    ↕ local model over a Unix socket
                                    ↓ bounded JSON request
                                 Rust governor in Bubblewrap
                                    ↓ denial or scoped proposal
                                 Python recheck → scoped effect → audit
```

## Who can authorize a change?

The operator chooses the workspace and grants at launch. The host owns identity,
time limits and approval. The model can propose a call. It cannot mint a session,
approve a note, apply a patch or reopen a revoked session.

The governor validates the call shape, context and requested effect against the
host envelope. The host checks the session and exact arguments again before acting.
A report changes the turn to evidence-only mode. Ordinary workspace results permit
only the narrower workspace tool set. Flagged content can further restrict access.

## State and isolation

- Conversation state is scoped by thread. Optional persistence uses local SQLite.
  Audit outcomes are separate from user content. Review retention when adding fields.
- A workspace is a bounded source snapshot. Drafts stay in memory until an operator
  reviews a diff and applies it. The test runner gets an isolated read-only copy.
- Guard observes enrolled paths. Scheduled jobs have their own lifecycle.
  Revoking a chat session does not shut down the monitoring service.
- The OS, host runtime, binaries, launcher and operator approval channel are trusted.
  Screening is heuristic. These controls do not guarantee protection on a compromised host.

Use the [boundary tests](../guides/security-demos.md) when changing this flow.
