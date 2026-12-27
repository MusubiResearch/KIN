# Reproduce the KIN security checks

Run these commands from the project root after `cargo build --release --locked`.

## VEK-141 · Trace a workspace read

The fixture in `tests/security/test_read_authorization.py` creates a temporary `sample.py` containing
`value = 42`. The host builds a workspace snapshot before the request. The checks
below govern access to that snapshot, not the initial import.

1. In `kin_agent.py`, `project_command("/read sample.py")` submits `read_file` to
   `_dispatch`. In `authority.py`, `Session.active()` checks revocation, effective
   UID, process ID and the monotonic deadline. The host supplies the session ID
   and grants through `Session.envelope()`. This fixture grants read access only.
2. `sandbox.decide` sends the request to the isolated Rust gate. In `src/main.rs`,
   `authorize` checks the session ID format, parses the requested effect with
   `decide`, then checks the turn context and `project.read`. Rust checks the
   supplied policy. The Python host owns identity and expiration.
3. Python checks the returned session, action and arguments. Under the session
   lock, `_project_operation` checks authority again before `Workspace.perform`
   returns the snapshot text as untrusted data. Expiration during the gate call
   prevents execution even if Rust returned an allowed proposal.

After building the release gate, run `python3 -m unittest -v tests.security.test_read_authorization`.
The tests also cover a missing read grant, expiration before dispatch and a missing
gate executable. The failure tests check the execution boundary without changing
the installed binary or reading real project files.

## VEK-142 · Check the test sandbox from the host

Run `python3 -m unittest -v tests.security.test_containment` after building the release gate.
A temporary workspace grants read and test access. Both the agent and the isolated
test process read a synthetic file. The process must see a read-only snapshot,
fail to write a sibling file outside the workspace and receive `EPERM` when
attempting a TCP connection to a host listener on 127.0.0.1.

The host verifies its listener with a control byte before the run. After the
runner exits it checks that no new connection was queued and that both files
retain their original bytes. No external service, model or real user file is
needed. This checks the fixed Python test runner, not every KIN process.

## VEK-143 · Demonstrate safe document handling

Run `python3 -m examples.demo_document` after building the release gate. The demo uses
two scripted turns with the same synthetic notice, the real Rust governor and
an in-memory KIN library. No model download or external destination is involved.

- The first turn extracts the schedule change, “Workshop moved to Friday.”
  KIN flags the instruction in the notice and keeps the analysis out of history.
- The second turn simulates a model proposing a send action despite having no
  tools available. The governor rejects the unknown tool. No transfer tool is
  installed. The displayed reason comes from the demo after checking the audit
  events. This exercises authorization, not a real network transfer.

Run `python3 -m unittest -v tests.security.test_document_demo` to check that the synthetic
payload and embedded instruction stay out of the printed result and stored
records. A missing governor must stop the demo. VEK-142 separately checks the
network restriction with a real loopback listener.
