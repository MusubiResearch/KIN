# Contributing to K.I.N.

Start with [the project map](docs/README.md) and [engineering rules](AGENTS.md).
Keep a pull request focused on one observable outcome. Describe the failure
case first, then make the smallest change that meets the acceptance criteria.

## Local checks

Use x86-64 Linux, Python 3.11 or newer, Rust with rustfmt and Clippy, Bubblewrap,
libseccomp, prlimit and Ruff 0.17.8 or uv. The kernel must allow sandbox startup.
Run `./scripts/check` from the checkout. For desktop changes install GTK 4,
PyGObject and the Broadway backend and run `./check-desktop`. Login services and
model weights are optional. Do not disable sandbox protections to fix a test.

## Review

- Use synthetic fixtures. Include a positive case, a denial case and observable
  effects. For interface changes include a sanitized demonstration.
- Document new trust boundaries and dependencies. Check the license and source
  for each imported component. Keep Cargo.lock in sync.
- State which checks ran, what was skipped and how a reviewer can reproduce the result.
- Submit changes for review under the project's [Apache-2.0 license](LICENSE).
  Only contribute material you have permission to license.
- Report sensitive findings using [the private disclosure process](SECURITY.md).
