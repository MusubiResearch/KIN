# K.I.N. project map

Start with the [user guide](../README.md) or the [agent guide](../AGENTS.md).
For an offline first run, build the release gate and run the
[document demo](guides/security-demos.md#vek-143--demonstrate-safe-document-handling).

| Area | Where to work |
| --- | --- |
| Policy and effects | [Rust gate](../src/main.rs), [session authority](../authority.py), [dispatch](../kin_agent.py) |
| Local isolation and screening | [Sandbox](../sandbox.py), [shield](../shield.py), [workspace](../workspace.py) |
| Intelligence and continuity | [Memory](../memory.py), [retrieval](../semantic.py), [skills](../skills.py), [learning](../learning.py) |
| Monitoring | [Guard](../guard.py), [scheduled work](../jobs.py) |
| Interfaces | [Line CLI](../cli.py), [thread console](../console.py), [Rust TUI](../src/bin/kin-tui.rs), [GTK](../desktop.py) |
| Verification | [Agent tests](../tests/agent/), [security tests](../tests/security/), [desktop checks](../tests/desktop/), [offline examples](../examples/) |
| Development and delivery | [Checks](../scripts/check), [CI](../.github/workflows/ci.yml), [contributing](../CONTRIBUTING.md), [public release](guides/public-release.md) |

## Design and decisions

- [Runtime and trust boundaries](architecture/runtime.md)
- [Hermes and OpenClaw authorization comparison](research/authorization.md)
- [Product roadmap](roadmap.md)
- [Security reporting](../SECURITY.md)

The Python runtime and launchers remain at the project root because installed services,
Guard and the TUI reference these paths directly. Keep new tests, examples and design
notes in their dedicated directories. Put a new runtime subsystem in a package when
its entry points and integrity monitoring can be updated together.
