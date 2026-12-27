# K.I.N. Agent 0.12.0

KIN is a local research agent with a Rust tool governor. She can read reports you delegate, search this thread and ask to remember a note for the current thread. Use synthetic data while evaluating this prototype.

## Start here

[Apache-2.0](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

- [Project map and goals](docs/README.md) · [Agent instructions](AGENTS.md)
- [Build and test](#build-and-test) · [Verify the security boundaries](docs/guides/security-demos.md)
- [Architecture](docs/architecture/runtime.md) · [Research](docs/research/authorization.md) · [Roadmap](docs/roadmap.md)

## KIN Desktop

Open **KIN Desktop** in the application launcher or run `kin-desktop`. It uses the same Python agent, Rust governor and isolated inference process as the terminal. The desktop starts with temporary history and note review enabled. The launcher also offers **Open with local history** and **Open read only**. Run one persistent interface at a time. Each open window starts its own local model process.

Use **Guard** to review file alerts from main, **Skills & plans** to inspect workflows, **Memory** to review approved notes, and **Activity** to check decisions. **Session** shows report delegation and offers revocation. Use the message field for all terminal slash commands. Review each proposed note in its own dialog. Only typing SAVE and clicking **Save once** authorizes it. Closing the dialog denies the request.

| Key | Action |
| --- | --- |
| Ctrl+N | Create a thread |
| Ctrl+L | Focus the composer |
| Ctrl+G | Review Guard |
| Enter | Send |
| Escape | Dismiss a dialog |
| F1 or Ctrl+? | Show shortcuts |
| Ctrl+Q or Ctrl+W | Quit |

The desktop takes the same report and skill flags as the terminal.

```sh
kin-desktop --persist --report=trial=/absolute/path/to/report.txt
kin-desktop --read-only --skill=/absolute/path/to/check.toml
```

The GTK 4 interface uses the system Python with PyGObject and the desktop theme. After building the release binaries on a configured inference host, run `./install-desktop` to install the per-user launcher and symlink in `~/.local/bin`. It references this checkout and requires desktop-file-utils. Run `./check-desktop` for isolated GTK widget tests using gtk4-broadwayd and a temporary Unix socket. Use `KIN_LIVE_DESKTOP=inference ./check-desktop` to verify a live sample workflow, audit and revocation.

## Model safety

Use `/screen REPORT` in Desktop or the TUI to check a delegated report locally without sending it to the model. The Rust governor checks the report grant. The result contains classifications only. Use `/security` or **Activity → Model safety** to see the latest 20 findings in the current thread. With local history enabled, KIN retains up to 128 timestamped findings per thread using action names and fixed reasons. Findings omit the matched text and tool arguments.

- After a model reads a report or searches memory, it can only answer. After a workspace operation, only authorized workspace tools remain available. Suspected instruction overrides in source or test results disable further tool use in the turn. Python narrows the advertised tools, and both Python and Rust check subsequent calls. Host-selected workflows such as `/run compare` still perform their own separately authorized reads.
- Chat with a suspected override uses analysis-only mode. Flagged exchanges stay out of history. Tool-derived answers and completed plans can be searched, but automatic replay into tool-enabled chat uses only the last four eligible direct or note-only exchanges. Older records without replay markers remain searchable. Human-approved notes have separate screening.
- KIN checks for recognizable private keys, token prefixes, authorization headers, credentials in URLs and password-like assignments. It withholds matching prompts, reports and answers, rejects matching note or draft requests and skips matching workspace files. A skipped file can affect test results. Recall excludes flagged rows before embedding. Existing local records are not erased.
- These are heuristic checks. They can flag examples in documentation, miss sensitive data and fail to recognize manipulative text. Avoid sharing credentials. A model can still produce misleading answers. Review diffs, instructions and permissions independently.

## Recall earlier work

Run `kin-desktop --persist --semantic` or `kin-agent --tui --persist --semantic`. The launcher also offers **Open local history with semantic recall**. Omit `--persist` for temporary threads. Use `/status` to check the mode.

- `/search car wheels` can find a saved note about automobile tires. `/recall What needs replacing on the car?` asks the local chat model to summarize up to four matching excerpts without tools. KIN displays the retrieved text, record IDs and UTC times separately so you can check the answer. Model citations can be missing or wrong. Summaries are transient and the governor logs the search decision.
- Both commands and the model's search tool use the current thread's recall grant. Queries must be 1–128 bytes. Semantic mode ranks matches by meaning and exact words. The encoder reads up to 240 characters per note or the first 94 question and 143 answer characters per exchange, truncated to 380 bytes. Lexical matching still scans the full text. Later details can be missed. The first search can take longer while the cache fills. A timed-out or invalid batch stops the search.
- In semantic mode, skill suggestions and `/solve` can also compare your question with approved descriptions if keywords give no clear winner. Close or weak semantic matches are ignored. A failed skill comparison leaves keyword matching available. Similarity is a heuristic and works best for English.
- The encoder runs in a separate CPU-only Bubblewrap process with no network access. Its cache of up to 1,024 vectors and content digests stays in memory. Candidates come from current thread rows each time. Deleting a note or clearing the thread flushes the cache. Persistent history remains plaintext.
- For a new inference host, place [the pinned BGE Small English GGUF](https://huggingface.co/CompendiumLabs/bge-small-en-v1.5-gguf/blob/d32f8c040ea3b516330eeb75b72bcc2d3a780ab7/bge-small-en-v1.5-f16.gguf) at `~/AI/Models/bge-small-en-v1.5-f16.gguf`. KIN checks SHA-256 `f0b2fef971e8366438bfd2d9aefea1b0115919389448806d290237f638bae999` at startup and never downloads weights. Run `KIN_LIVE_ENCODER=1 python3 -m unittest tests.agent.test_semantic` to exercise the real encoder.

## KIN terminal

Run `kin-agent --tui` for temporary threads. Add `--persist` to save local conversations or `--read-only` to disable model note requests. These flags are independent. With both flags, chat and audit records are still saved. The original line interface stays temporary.

Press Ctrl-P to filter commands or create and switch threads. Use arrows and Enter to choose. Page Up and Page Down scroll. A dot marks an unread reply. One model turn runs at a time. Ctrl-C closes the terminal. Review the thread and exact note before typing SAVE. If the review cannot fit, enlarge the terminal or press Escape to deny.

- `/status` shows the profile, active Linux process identity and scoped report IDs.
- `/audit` shows the latest 20 decisions and `/notes` lists saved notes.
- `/forget ID` removes one note. Earlier chat may still contain it. `/clear NAME` clears the current named thread including its audit. Both revoke the session.
- `/revoke` stops further turns in that thread. `/renew` creates a fresh session.
- `kin-agent --tui --report=trial=/absolute/path/to/report.txt` delegates an immutable UTF-8 snapshot to main for this run. Ask Kin to use read_report with ID trial. Up to 16 reports of 2048 characters each are supported. File paths stay with the host. Responses may quote report contents.

Persistent storage uses a private directory at `~/.local/state/kin-agent` and a mode 0600 SQLite file. Data is plaintext. A local profile ID provides continuity under the same OS user. Anyone with access to that account can read it. Run one persistent console at a time. Each thread keeps up to 500 completed exchanges, eight approved notes and 512 audit events. Only eligible recent chat context is replayed. Each run creates new sessions and requires fresh approvals. The profile confers no permissions.

## Project workspaces

Choose a dedicated local source directory you trust. Use an absolute path without symlinks. With no workspace, project tools are unavailable. A workspace belongs to main and is never delegated to scheduled jobs.

```sh
kin-desktop --workspace=/absolute/path/to/project --allow-edits --allow-tests
kin-agent --tui --workspace=/absolute/path/to/project --read-only
```

The workspace flag alone gives access to a startup snapshot. Use `/files`, `/read relative/path.py` and `/find literal text`, or ask Kin to use list_files, read_file and search_files. The model can request a one-based starting line. Reads return up to 2048 characters. Search returns up to eight matching lines. The model's list is capped at 40 paths. Reopen KIN to load outside edits.

**Drafts.** Add `--allow-edits` to let Kin propose exact, single-match substitutions in existing sources with stage_edit. This is incompatible with `--read-only`. The model can only change the in-memory copy. Drafts disappear on revocation, renewal or exit. Files with pending drafts are starred in `/files`.

1. Ask Kin to inspect the code and stage a change.
2. Use `/diff relative/path.py` to review one file. Lines are escaped so control characters and missing final newlines are visible.
3. If enabled, `/test` checks the snapshot with all drafts. Review the output, including the number of tests discovered.
4. Use `/apply TOKEN` from the latest diff within two minutes, or `/discard relative/path.py`. A review is single-use and invalidated by another edit. The host requests a separate governor decision and rechecks identity, original metadata and contents before replacing one file. A change in another program will usually invalidate the review. Use a clean working tree without concurrent writers. The final check and rename are separate OS operations. Keep backups.

**Tests.** `--allow-tests` separately authorizes the operator and the model to run Python unittest discovery on the snapshot, including draft code. This executes project code. Use only on trusted projects. Bubblewrap isolates the process with a read-only source copy, Python and system libraries. A libseccomp filter restricts system calls including network sockets and child process creation. CPU, address space, wall time and output are bounded. There is no dependency installation or fallback to host execution. Tests needing third-party packages, writable folders or subprocesses may fail. A test process can print misleading output. The result is evidence about this isolated copy only.

**Scope.** Up to 256 source files, 128 KiB each, 4 MiB total, ten nested levels. The allowlist in workspace.py includes Python, Rust, JavaScript, TypeScript, Markdown and other source formats. It excludes hidden entries, common build trees, symlinks, hard links and common credential filenames. Secrets can still occur in allowed files. Review the directory first. Persistent chat may retain quoted excerpts. Apply requires an owner-writable regular file owned by the current user, without special mode bits, extended attributes or group/world write access. Creation and deletion are unsupported.

Run `KIN_LIVE_DESKTOP=workspace ./check-desktop` on Nova to exercise a temporary arithmetic fixture through the desktop with the real local model, including the test failure, draft, controlled approval and audit.

## Guard

Guard checks selected local files every 15 seconds without loading a model. Start with a known good installation. The first command records fingerprints for the KIN launcher, Python runtime files and release binaries. Run it once. Existing baselines are preserved on conflicts.

```sh
kin-agent --guard self
kin-agent --guard start
kin-agent --guard status
```

With the user units installed, Guard starts at login. Without them, `start` runs `kin-guard.service` for the current user manager lifetime. Restart a transient service after reboot or a full logout. `kin-agent --guard stop` stops this service. `kin-agent --guard watch` runs in the foreground instead. The TUI shows the last heartbeat as stale after 45 seconds. It refreshes every three seconds when idle. A heartbeat describes monitor activity and says nothing about overall system safety.

- `kin-agent --guard add config=/absolute/path/to/file` adds a regular file. Use a non-sensitive label. Up to 64 files of 16 MiB each can be monitored. Symlinks in the path are rejected.
- `kin-agent --guard scan` checks now and exits with code 2 for open alerts. `kin-agent --guard events` shows recent transitions. `kin-agent --guard status` shows local paths and current changes.
- Verify an intentional change independently before using `kin-agent --guard accept LABEL TOKEN` with the token from status. This updates one baseline only if the current observation still matches. `kin-agent --guard remove LABEL` stops tracking one file. These are operator commands outside the model tool set.
- In the TUI, open main and use `/alerts` or `/run triage integrity`. The governor checks report access. Kin receives counts, up to ten open alert labels and states, and up to four recent transitions. Paths, hashes, review tokens and watched contents stay out of this report. The header count is visible across threads. Model analysis can be wrong and cannot accept a baseline.

The private SQLite file in `~/.local/state/kin-guard` stores paths, fingerprints, metadata and the last 512 transitions in plaintext. Changes in content, access mode, owner, identity and availability are checked against the initial or explicitly accepted baseline. Polling can miss brief changes. There is no automatic repair, quarantine or system-wide coverage. Anyone controlling the host account can change the monitor or its database. Software updates may trigger legitimate alerts.

### Incident review and local notifications

Guard groups changes to each enrolled file until it matches the baseline again, the operator accepts a verified change or the operator removes the file. It retains all open incidents and up to 128 closed incidents. A repeat change after closure gets a new ID. Restored means the latest observed fingerprint matches again. It says nothing about what happened in between.

Guard gives urgent priority to deviations in KIN runtime files, unsafe paths, ownership changes and newly added group or other read/write, execute or set-ID permission bits. Other deviations still require review. The highest priority persists through the incident. An urgent event can be a legitimate update.

The watcher sends local desktop notifications by default using notify-send. They contain counts only. Guard waits at least one scan interval and batches notices at most once every two minutes. It retries failed delivery and can notify again when priority rises. Brief incidents observed and restored between deliveries remain eligible. Notifications depend on the desktop session. Use `kin-agent --guard quiet` to mute them and `kin-agent --guard notify` to re-enable pending notices. Neither command stops monitoring. Run `kin-agent --guard incidents` for local records without loading a model.

In the main thread of KIN Desktop or the TUI, use the following commands.

- `/incidents` lists six records at a time. Use `/incidents 2` for the next page.
- `/incident` explains the highest priority open incident with fixed checks based on observed changes. Supply the number as in `/incident 12` to inspect a particular incident, including a closed one.
- `/investigate 12` adds a separate local model interpretation. This uses the governed integrity report grant and no model tools, chat history or file contents. It discards the interpretation if the recorded incident changes while analysis runs. Check the timestamps and verify independently. Only the operator can change baselines.

## Scheduled jobs and login services

Run `./install-services --check` to verify the user units. After enrolling KIN with `kin-agent --guard self` on a fresh installation, run `./install-services` to register `kin-jobs` and enable Guard and the scheduler at login. The installer can replace KIN's transient Guard for the same checkout. It uses the current user's systemd manager. No administrator account, outside service or login lingering is needed. The machine must be awake and the user manager running. No analysis jobs are added by the installer.

```sh
kin-jobs add integrity-summary guard --every 6h
kin-jobs add daily-brief brief --every 1d --report /absolute/path/to/report.txt --goal "Summarize changes"
kin-jobs add review triage --at 2030-05-10T15:00:00Z
kin-jobs list
kin-jobs run daily-brief
kin-jobs history daily-brief
kin-jobs pause daily-brief
kin-jobs resume daily-brief
kin-jobs remove daily-brief
```

- `guard` checks enrolled files and stores a short summary without inference. `brief` and `triage` load the local model for an isolated read-only analysis. Without `--report` they use the current Guard summary. Jobs cannot use chat memory, request writes or run custom commands. The report goes through the same governor as interactive reads.
- Each scheduled report is a regular UTF-8 file up to 2048 characters. KIN reads it afresh. Symlinks and changes to device, inode or owner stop the run. Remove and recreate the job after verifying a replacement. In-place edits are included automatically. Report text can influence the answer.
- Choose an interval of 5 minutes to 90 days or a future ISO 8601 timestamp with a timezone. The timer checks every minute. Due work runs serially, up to eight jobs per tick. Missed intervals coalesce into one run. Interrupted work is marked on the next tick and retried if due. A failed one-time job finishes with a failure record. A manual run consumes a one-time job. Pausing cancels publication of in-flight results. A model request already in progress may finish.
- In main, use `/jobs` or **Scheduled jobs** in Desktop, then `/job NAME` for the last three results. Only operator commands manage schedules. Job results are separate from chat history. The private plaintext database at `~/.local/state/kin-jobs/jobs.sqlite3` retains up to 64 jobs with 32 results each. Results may quote report contents. Removing a job deletes its stored runs.
- Inspect units with `systemctl --user status kin-guard.service kin-jobs.timer`. Stop future scheduled runs and login monitoring with `systemctl --user disable --now kin-jobs.timer kin-guard.service`. Stop an in-progress timer worker with `systemctl --user stop kin-jobs.service`. Use `kin-jobs tick` to run due work manually.

## Skills and resumable analysis

Try this sequence in `kin-agent --tui --persist`.

```text
/skills
/run brief demo What is the validation accuracy?
/search accuracy
/plan compare demo accuracy
/step
/resume
/audit
```

- `/run triage REPORT` reviews evidence, assesses risks to user data and produces a defensive checklist. Replace REPORT with a delegated ID.
- `/plan auto REPORT GOAL` asks the model to propose two to four analysis steps. Review the proposal before using `/step` or `/resume`. Even `/run auto` stops for review.
- `/plan` shows the latest plan, including intermediate results. Each step checkpoints to the thread. A new plan can replace a completed one. Use `/cancel` to remove a plan between turns. Ctrl-C exits during inference.
- Reattach the same report after restarting. A resume checks the report and any retrieved matches again. If the evidence changed after a checkpoint, start a fresh plan. The final answer becomes an ordinary chat exchange. Plan outputs and history may contain quoted evidence, including forgotten notes. Use `/clear NAME` to remove the thread.
- `/search WORDS` returns up to four excerpts from earlier exchanges and approved notes in this thread. By default, search matches up to eight literal terms and favors notes and newer records on ties. The TUI enables this tool for chat by default. The Python API requires `Grants(recall=True)` and a Library. Recent context is supplied independently.

### Find a procedure while chatting

Try `/solve demo Check accuracy and explain limitations`. Kin previews a matching learned procedure or generates a new plan when no clear match exists. Review the steps before using `/step` or `/resume`. Planning does not read the report. Every execution checks the current report grant.

When a newly generated `/solve` plan finishes, Kin makes one extra local model request to draft a reusable skill. The completed analysis is saved first. This skips read-only mode, a full skill library and an existing live review. Kin proposes a name and up to eight keywords derived locally from the goal. They may contain private information. Check the keywords, description and every step before using `/adopt TOKEN`. Use `/dismiss` to discard the preview or `/learn NAME` to request a different draft without automatic keywords.

After approval, ask about accuracy again. Desktop and the TUI show a separate suggestion with matching words. Desktop's **Inspect skill** button opens the saved steps. Use `/suggest KEYWORDS` to see up to three matches, including weaker matches, or `/plan NAME REPORT` to preview a specific procedure.

Matching compares whole words in your current message with approved names, keywords, descriptions and steps in this thread. It favors names and keywords. Weak or tied top scores suppress automatic suggestions. Default keyword matching can miss synonyms. Add `--semantic` to try matching by meaning as well. The host keeps suggestions out of the model prompt and chat history. Suggestions never launch a procedure.

### Learn from a completed analysis

In the TUI or Desktop, run `/run brief demo` and then `/learn metrics`. Kin drafts a reusable procedure from the steps and any feedback after the name. The draft request omits the report, goal, results and chat history. Steps can still contain private details. Inspect every line and skip confirmation if anything looks wrong.

- Type `/adopt TOKEN` with the displayed one-use code within two minutes. Each change requires a fresh preview. The Rust governor checks the host-reviewed digest. A different session, thread or updated skill library invalidates the review.
- Inspect with `/skill metrics` and run with `/run metrics demo`. Supply a currently authorized report ID each time. Procedures have no tools or saved permissions. A comparison copied into a learned skill does not inherit memory search.
- Append an exact instruction with `/refine metrics Check whether the sample size was reported.` or replace the second step with `/refine metrics #2 List uncertainties.` Review again before adopting. Each procedure has up to five steps.
- Preview the preceding version with `/rollback metrics` or remove every saved version with `/unlearn metrics`. Confirm with the fresh code. Existing plan snapshots and past conversations remain until cleared.
- Each thread holds up to 16 learned skills and three versions per name. Use `--persist` for local plaintext storage across restarts. Read-only sessions can use saved procedures but cannot change them. Built-in and loaded file names take precedence.

Load a custom skill with `kin-agent --tui --skill=/absolute/path/to/check.toml` and run `/run check demo`. Use trusted files. Skills are instructions to the local model and can influence its conclusions. KIN accepts up to 16 TOML files of 8 KiB each, with one to five single-line steps per skill. There is no executable field. The host chooses the sources and checks each read through the governor. Analysis calls receive no tools. An unexpected tool call stops the step.

```toml
name = "check"
description = "Check a report for unsupported conclusions."
steps = [
  "Extract each measurable claim and supporting evidence.",
  "List assumptions and propose a safe way to verify each one."
]
```

## Line interface on Vector or Nova

Run `kin-agent --probe` for a read-only test. It requires one authorized demo read and an answer containing the fictional score 87. This checks the tool path. The score is sample data.

Run `kin-agent --read-only` for chat with report access or `kin-agent` to enable note review. Try **Read the demo report. What was the validation accuracy?** Then ask **Propose saving a note that the demo uses synthetic data.** The terminal quotes model output. Only a separate interactive review accepts `SAVE` for the displayed note. The input prompt can stay open, but a response after 60 seconds is rejected.

- `/status` shows the session identity, model and grants.
- `/audit` shows the last 128 events. Check actual actions here because model answers can be wrong.
- `/notes` lists up to eight approved notes. Notes and four recent exchanges are kept in RAM. Context can overflow.
- `/revoke` revokes the session and exits. `/quit` exits.

## Python interface

Run from this directory on a configured inference host.

```python
from authority import Grants
from kin_agent import KinAgent, LocalModel
from sandbox import inference

with inference() as (name, path):
    kin = KinAgent(
        LocalModel(name, path),
        reports={"trial": "Held-out accuracy 0.87."},
        grants=Grants(frozenset({"trial"})),
        ttl_seconds=1800,
    )
    print(kin.chat("Use read_report on trial. What is the accuracy?"))
    print(kin.events)
    kin.revoke()
```

An explicit `Grants()` disables both tools. Omitting grants delegates all supplied reports and enables note review if an approval callback is supplied. For writes, use a trusted synchronous `approve(text)` callback that presents the exact note separately and returns literal True only after a fresh human decision. A custom model callable runs inside the trusted host process and must be trusted code.

## Enforcement and limits

1. Python creates a random session ID bound to the effective Linux user and process. The device name is informational. Sessions expire after 30 minutes by default. There is no remote user authentication.
2. The model proposes one function at a time. Python adds scope and session information. The Rust governor parses the bounded request, rejects unknown fields and checks report IDs or permission to request review. Missing isolation or an invalid decision blocks the action.
3. Python verifies the session, action and arguments again. It checks authority under a lock at the point of reading or appending. Revocation during review blocks the append. Revocation cannot recall data already disclosed.
4. The launcher runs llama.cpp and each governor invocation in separate Bubblewrap sandboxes with isolated network namespaces. The governor gets read-only libraries and executable, with CPU and memory limits. The model gets read-only runtime and weights, private temporary storage and a writable socket directory. The host moves the Unix socket outside that mount before connecting. Nova also exposes NVIDIA devices and read-only system information for CUDA.

The host Python process, launcher, installed binaries, kernel, drivers and human review channel remain trusted. KIN exposes a scoped project snapshot, reviewed edits and a fixed optional test command. General shell access is unavailable. These controls cover KIN tool actions. The optional persistent log is user-editable. Guard checks enrolled files only. Host compromise and model mistakes remain possible.

See the [security walkthroughs](docs/guides/security-demos.md) for the authorization trace, sandbox probes and offline document demo.

## Build and test

Use x86-64 Linux with glibc, Python 3.11+, Cargo, prlimit and Bubblewrap supporting disabled nested user namespaces. The OS must allow the sandbox to start. The offline tests need no model. They exercise real isolated gate processes and scripted model behavior, including a report that attempts to influence a note approval.

```sh
cargo build --locked --release
cargo test --locked
python3 -m unittest -v
```

Live inference uses the paths and hostname profiles in sandbox.py for Vector (Qwen3.5 4B CPU) and Nova (LFM2.5 1.2B GPU). Vektra Prime runs only offline tests with the Vector-built gate. The machines hold independent snapshots. Rebuild and retest after changes.

## Design references

- [Hermes AIAgent](https://github.com/NousResearch/hermes-agent/blob/064c0c9df2d1df27a813b5978bcd11fd757dcb2d/run_agent.py) inspired the Python facade and separation of model and effects. Its approval/boundary.py, approval/floors.py and agent/tool_guardrails.py informed the scope display, unconditional refusals and turn budget.
- [Elakyn Gate](https://github.com/MusubiResearch/elakyn/blob/da034511f4599d38462dd26c8d81ce54ec6fe127/packages/kin/src/gate.ts) informed single-use reviews. Each note needs fresh approval.
- [OWASP prompt injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) motivates treating document instructions as untrusted.

The defensive tests compare ordinary and manipulated reports, including attempts to cross from evidence into a write. The live demo probe checks a legitimate read and answer separately.
