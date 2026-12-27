# Security policy

K.I.N. is a research prototype. Use synthetic data for evaluation. No release
line currently carries a production security support commitment.

## Report a concern privately

Use **Security → Advisories → Report a vulnerability** on the official repository
when available. If unavailable, request a private contact channel from the
maintainer before disclosing details. Keep sensitive findings out of public issues,
pull requests and chat logs.

Include the revision, platform, intended scope, observed behavior, impact and
a minimal synthetic reproduction. Remove credentials, private paths, prompts
and user files. Never submit live keys or private incident databases.

## Review boundaries

Prioritize unexpected tool execution, permission reuse, unintended persistence,
cross-thread disclosure, sandbox failure and sensitive output. See
[the runtime map](docs/architecture/runtime.md) for trusted components.
When fixing a report, add a regression test that demonstrates the intended
outcome. Coordinate disclosure with the reporter before publishing details.
