# Current resource versions within frozen task scope

P03 task creation freezes the selected resource IDs, relationship facts, owner,
department, sensitivity, field classifications, recipients, requested role and
workflow bindings. It stores the starting record versions in provenance. A
business write can increase a record's version without expanding any of those
bindings. A later proposal therefore needs current versions, not a permanent
comparison against the task-creation versions.

`refresh_scope` asks a trusted metadata client for exactly the ordered set of
resources in the task's persisted provenance. `current_scope` verifies the
complete response against that provenance and returns current versions for
proposal preconditions. It tolerates changes to record `version` and the
ordinary workflow `status` fact. It denies missing/reordered records, a changed
run or fixture, version rollback below the task-creation snapshot, and changes
to the authority-bearing facts above. A caller must not substitute agent or
prompt-supplied metadata for the trusted response.

P02 serves a selected metadata response from one SQLite transaction. Its
`metadata_in` helper also reads within a caller-held business-state
transaction and rejects a connection without an active transaction; a rollback
test proves it sees that transaction's uncommitted
version and leaves no change after rollback. The P03 comparison is currently
a component check; it does not yet coordinate that P02 transaction with the
separate control-store transaction. P04 admission must establish a consistent
lock order and revalidate current task lifecycle, principal, policy, scope and
proposal versions before committing an ALLOW intent. A P03 version refresh by
itself does not grant an action.

Verification uses the real P02 SQLite state and authenticated `/v1/metadata`
route. A P02 committed role grant followed by an access-ticket close uses freshly
resolved versions for each test-only operation envelope. A status write advancing the resource version keeps the frozen scope;
owner, classification, recipient and relationship changes fail closed. The
The P03-VERSIONS gate covers this real P02 component behavior. Cross-store
synchronized admission and an admitted workflow write followed by a fresh
gateway proposal are P04 acceptance requirements.
