# Preparing a public K.I.N. release

Work in the standalone KIN repository. Never publish the surrounding workspace.
Running the checks below does not create a remote or publish anything.

## 1. Inspect the source

- Confirm the intended owner, repository name, branch and visibility. Check
  `git rev-parse --show-toplevel`, `git remote -v` and `git status -sb` locally.
- Review provenance, Apache-2.0 license, attribution and third-party notices.
  Verify redistribution rights separately for binaries, icons and model weights.
  Keep private launch settings, keys, databases, screenshots and logs out.
- Review the version in Cargo.toml, Cargo.lock, pyproject.toml and README.md.
  Check docs, security contact, changelog, issue templates and reproducible setup.

## 2. Inspect exactly what would ship

Stage reviewed paths explicitly. Run `git diff --cached --stat`, review the
full staged diff and inspect `git ls-files`. Ensure the author identity is
appropriate for a public commit. Run `./scripts/preflight` with Git and Gitleaks v8.
The script scans the index in a temporary directory, scans available history
and exercises a clean build. It cannot establish ownership or guarantee that
every private detail was detected. Review text, filenames and history manually.
If a secret was committed, stop, rotate it and resolve the history before release.

## 3. Review on the hosting service

Only after authorization, create or select the intended repository. Prefer a
private staging repository. Verify the remote and push only the reviewed branch.
Review the default branch, required checks, least-privilege workflow permissions,
dependency alerts, secret scanning, push protection and branch rules where available.
Set up a private reporting route and verify the Security tab when visibility permits.
Do not publish private issue links, test credentials or deployment environments.

## 4. Release

Get explicit approval for the visibility change or public push. Verify the rendered
README, detected license, issue forms and clone instructions from a fresh checkout.
Require passing CI on the exact revision. Tag only a reviewed commit. Publish
release notes, checksums and third-party notices for any artifacts you distribute.
Record the release URL, revision and known limitations. If a check fails, stop
before the next step and preserve the evidence.
