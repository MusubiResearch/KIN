# K.I.N. roadmap

The goal is a capable, independent security companion. A person should be able
to ask what changed, inspect the evidence, choose an action and verify its result.

## Demonstrated in the current prototype

- VEK-141 tracks one authorized read through Python and Rust and checks denial paths.
- VEK-142 observes file and network restrictions on the Python test runner.
- VEK-143 demonstrates document analysis with scripted model replies and real policy checks.

These are bounded tests. They do not establish general resistance to prompt injection.

## Proposed next milestones

| Outcome | Evidence needed |
| --- | --- |
| Control ongoing work | An operator can narrow permissions without restarting. A pending action cannot survive withdrawal. |
| Investigate an alert locally | A real local model summarizes a synthetic incident, cites evidence and distinguishes uncertainty. |
| Resume a reviewed task | After a restart, KIN recovers progress without reusing authority or repeating completed effects. |
| Extend tools safely | A documented adapter declares capabilities, limits, failure modes and audit fields. Untrusted output cannot grant more access. |
| Prepare a public preview | A clean checkout passes CI, the desktop and terminal flows are exercised, and licensing and disclosure are reviewed. |

Keep research on custom foundation models separate from runtime requirements.
Choose work using the issue tracker and update this document when scope changes.
