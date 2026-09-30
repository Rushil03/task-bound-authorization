# Manual approval review

This is a development-stage terminal interface for the separate approver control API. It does not issue credentials or configure a production approver directory. Use only a credential issued by a trusted approver identity system for the target run and workflow; the server rechecks current eligibility at decision time. An agent or controller token cannot resolve an approval.

The credential file must be a regular, owner-owned file with no group or other access (`chmod 600` on a Unix host). The CLI rejects symlinks and reads the token without placing it in process arguments or output. Provide a bare HTTPS origin for the approver control listener; redirects are not followed. No production origin is specified by this repository.

Run from the repository root, replacing the quoted placeholders with the actual values for the environment:

```sh
uv run --locked python -m least_privilege_agent.gateway.operator_cli \
  --base-url 'https://<APPROVER_CONTROL_ORIGIN>' \
  --token-file '/path/to/owner-only-approver-token' \
  --approval-id '<APPROVAL_ID>'
```

The CLI retrieves the immutable approval, decision, action, parameters, constraints, and resource preconditions, then prints them as JSON with terminal control characters escaped. Inspect the full target, recipients, content, effect, versions, and policy binding. To approve or reject, type exactly `APPROVE <APPROVAL_ID> <BOUND_DIGEST>` or `REJECT <APPROVAL_ID> <BOUND_DIGEST>` at the prompt. Any other input cancels without sending a decision.

The CLI prints a command ID before sending. If the response is lost or uncertain, keep that ID and retry the *same* decision with `--command-id '<ORIGINAL_COMMAND_ID>'`. A resolved approval cannot start a new command through the CLI; a replay uses the original command ID. A rejection, expiry, or changed proposal requires a separate operation. The server remains the source of truth: a printed or returned status is not proof that a HIGH action ran. Approval consumption and tool execution are later P05 work.
