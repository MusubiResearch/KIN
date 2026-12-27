# VEK-144 · Who can authorize a tool?

**Decision.** Keep the source of a request separate from the authority to act.
A document may change KIN's answer. Only host-granted access can change which
effects are available. A user review should identify exactly what will change.

| System | Evidence and authority | Withdrawal |
| --- | --- | --- |
| Hermes Agent | The [tool result builder](https://github.com/NousResearch/hermes-agent/blob/61c7946f945c456df1c456b3b8ce7540e24b39c6/agent/tool_dispatch_helpers.py) wraps selected external tool results as untrusted content. [Approval handling](https://github.com/NousResearch/hermes-agent/blob/61c7946f945c456df1c456b3b8ce7540e24b39c6/approval/gate.py) keys session approvals by session and profile. | Withdrawal can cancel a pending request. Clearing a session removes associated session grants and cancels pending waits. |
| OpenClaw | [Prompt injection guidance](https://docs.openclaw.ai/gateway/security/prompt-injection) treats external content as a potential source of instructions. [Exec approvals](https://docs.openclaw.ai/tools/exec-approvals) combine host policy, allowlists and human review. | Deny the pending action or choose one-time approval. Review and remove a persistent allowlist entry to prevent future matching approvals. |
| KIN | The operator delegates reports and workspace access. The dispatcher places report results in evidence context. The Rust governor denies further effects in that context. A note requires fresh confirmation. | Use `/revoke` to retire the current session. `/renew` starts with the original launch grants. It does not remove a specific capability permanently. |

## Next experiment

Offer an operator-only way to drop test execution for the running console.
Keep authorized reads usable. Verify that stale approvals and queued work cannot
start tests after withdrawal, that renewal retains the restriction, and that
another thread receives no extra permissions. Inspect both the advertised tools
and the actual sandbox call count. Use a synthetic workspace.

## Limits

This comparison reviews documented behavior and a pinned Hermes checkout.
It is not an independent audit of either upstream product. Marking a string as
untrusted cannot enforce an authorization decision. Revocation cannot undo a
completed effect. A running worker needs separate cancellation semantics.
