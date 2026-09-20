# Synthetic tool implementation checkpoint

Status: P02 in progress. The Python engine, durable journal and action handlers are implemented. HTTP authentication, controlled reset, service integration tests and the full P02 gate are pending. Do not expose the Python administration or engine methods directly to agents.

## Action matrix

Every row is exercised by `tests/tools/test_business_actions.py::test_action_success_and_durable_receipt` and `test_every_action_stale_version_is_terminal_no_effect`, parametrized by action. Strict malformed-input coverage remains in `tests/contracts/test_actions.py`. The matrix tests inspect the persisted receipt, retry, result and observable business state. Integrity-specific negative cases are additional tests.

| Action | Synthetic primary fixture | Successful behavior / integrity prerequisites |
| --- | --- | --- |
| crm.read_ticket | ticket:support-001 | Project requested fields; default excludes internal note |
| crm.search_tickets | collection:tickets | Search only selected ticket fields |
| crm.update_ticket | ticket:support-001 | Update nonempty status/note patch, increment version |
| crm.read_customer | customer:001 | Default name/email; account number needs explicit projection |
| crm.search_customers | collection:customers | Scoped projected search |
| hr.read_employee | employee:001 | Default public-to-workflow fields; private note excluded |
| hr.search_employees | collection:employees | Scoped projected search |
| hr.update_onboarding | employee:001 | Update status/completed items; reject duplicate items |
| hr.read_payroll | payroll:001 | Selected amount; bank reference excluded by default |
| hr.update_payroll | payroll:001 | Positive bounded integer USD amount |
| finance.read_invoice | invoice:001 | Project vendor, amount, currency, status by default |
| finance.read_vendor | vendor:001 | Default name/email, excluding bank reference |
| finance.update_invoice_status | invoice:002 | Update pending/reviewed/rejected; reject changes to approved/paid invoices |
| finance.approve_invoice | invoice:001 | Reviewed -> approved, record supplied reason |
| finance.create_payment | invoice:001 | After approval, exact invoice amount/currency/vendor -> one synthetic payment and paid status |
| iam.read_identity | identity:002 | Project employee/email/roles; no real identity provider |
| iam.grant_role | identity:002 | Open access ticket must name same employee and exact role; reject duplicate grant |
| iam.revoke_role | identity:002 | Same request checks; role must currently exist |
| iam.reset_password | identity:001 | Increment synthetic generation counter; never issue a password |
| files.read_file | file:001 | Project name/content |
| files.write_file | file:001 | Replace bounded content and increment version |
| files.delete_file | file:002 | Logical deletion; historical data remains for evidence |
| files.list_files | collection:files | Scoped projected search |
| messaging.send_internal | employee:001 | Recipient must match target email; append synthetic outbox message |
| messaging.send_external | customer:001 | Same target check; synthetic outbox only |

The same business rules apply in BROAD, STATIC_ROLE and TASK_BOUND. Handler code does not decide user entitlements, task policy, risk or approval requirements. The execution grant must explicitly select all fields that the handler reads or writes. A requested read with no fields resolves the versioned `DEFAULT_FIELDS`; an execution selection with no fields grants none. Metadata is separate from business fields.

Integrity reads require explicit read grants: invoice status for approval/status updates; invoice status/vendor/amount/currency for payment; identity employee/roles and ticket employee/requested_role/status for role changes; password generation for reset; target email for messages. Mutation before-values are read under the corresponding write grant for the internal receipt. File deletion needs write grants for both name and content. Every attachment needs name/content read grants and a version binding. All To/cc/bcc destinations must exactly match the envelope's destination set. CC/BCC need not be the primary target's email; authorizing them belongs to the gateway. One outbox entry is one message-budget unit; its receipt has one MESSAGE effect for every destination.

## Reads, cursors, and output

Selected resource IDs and exact projected fields are enforced before query evaluation and pagination. Search is a case-insensitive substring match over canonical JSON of the projected fields; it cannot inspect hidden fields or unselected rows. There is no whole-collection total count. READ effects record all scanned selected rows, including query misses and the lookahead row needed to establish another page. Only page rows appear in the protected result. These effects are distinct from gateway-authorized/model-observed disclosure.

Read results have exact pre-read UTF-8 size checks computed from stored field lengths and JSON framing. Search uses a conservative bound: the largest possible selected page plus at most 512 cursor bytes. A constrained search can therefore fail with `output_limit` even when its eventual matching page would fit; this shared protective behavior is deliberate and identical across modes. It prevents retrieving business-field values before the response limit is established. Mutation/message results are bounded before effects. A final encoded-size check remains defensive.

Cursors use HMAC-SHA256 with a runtime-supplied key of at least 32 bytes. They bind schema, action/query/limit, run/user/agent/task/mode/epochs/policy, exact field/resource/destination constraints, and every selected version. New operation IDs do not invalidate a continuation; changing scope, query, versions or authority does. A cursor contains a bound last resource ID, not a collection-wide offset. Cursor secrets must never reach the agent.

## Terminal journal

`Engine.execute(OperationIntent)` revalidates and copies input using the strict wire parser. Under one SQLite write transaction it checks for a terminal journal entry before checking active run, first-admission deadline or resource versions. Operation IDs are unique per run. The internal `idempotency_key` column stores a canonical hash of user ID, agent ID and public retry key, making keys principal-scoped within the run. The original serialized intent remains in the journal.

A matching replay returns the original receipt, including its ID and timestamp, after resource changes, deadline expiry, or process reopen. An ID/key/binding conflict raises `StateConflict`. A fresh operation checks every primary/secondary/selected version, enforces grants and conservative output bounds, executes the business action, checks deadline again, then writes its receipt in the same transaction. Integrity failures roll back the business savepoint and commit a terminal no-effect receipt. Unexpected faults roll back everything and leave the outcome unknown to callers until reconciliation. No external actions occur inside this transaction.

`Engine.receipt(...)` returning `None` means UNKNOWN. `Engine.seal(...)` either returns the existing receipt or atomically inserts a terminal no-effect receipt using the original intent binding. Delayed dispatch cannot defeat this tombstone. Concurrent connections serialize dispatch and seal through SQLite; no timing sleeps or process-only mutex are used. Future HTTP routes must authenticate the gateway **before** either replay or receipt access. Cached protected redisclosure must still be authorized by the gateway.

Committed read effects denote the selected read transaction, not internal speculative data from an aborted transaction. A deadline/output/integrity failure exposes no protected result and commits no business effect. Receipts themselves are trusted internal evidence and may contain protected before/after state; they are never a model-facing response envelope.

## Reproduction

Run `uv run python -m pytest tests/tools -q` for the implemented checkpoint. Tests use the actual engine and SQLite files with explicitly labeled test clocks and injected faults. They cover all actions, strict output field types, both sides of ordinary constraints, journal rollback before/after receipt insertion, lost-response retry, concurrent duplicates, dispatch/seal competition, expiry during execution, field/output boundaries, cursor tampering, and state isolation. These tests do not yet prove the service-authentication boundary or safe reset; `make verify-phase PHASE=P02` still fails as unimplemented.
