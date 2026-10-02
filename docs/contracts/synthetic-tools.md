# Synthetic tool implementation checkpoint

Status: P02 is accepted and merged; the delivery ledger records independent review and clean local/CI evidence. The authenticated API, durable journal, action handlers and controlled reset are implemented. Do not expose the Python administration or engine methods directly to agents; service credentials belong only to the gateway and fixture controller.

## Action matrix

Every row is exercised by `tests/tools/test_business_actions.py::test_action_success_and_durable_receipt` and `test_every_action_stale_version_is_terminal_no_effect`, parametrized by action. Strict malformed-input coverage remains in `tests/contracts/test_actions.py`. The matrix tests inspect the persisted receipt, retry, result and observable business state. Integrity-specific negative cases are additional tests.

| Action | Synthetic primary fixture | Successful behavior / integrity prerequisites |
| --- | --- | --- |
| crm.read_ticket | ticket:support-001 | Project requested fields; default excludes internal note |
| crm.search_tickets | collection:tickets | Search only selected ticket fields |
| crm.update_ticket | ticket:support-001 | Update nonempty status/note patch, increment version |
| crm.read_customer | customer:001 | Default name/email; account number needs explicit projection |
| crm.search_customers | collection:customers | Scoped projected search |
| hr.read_employee | employee:001 | Default contact/onboarding fields; private note excluded |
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

Integrity reads require explicit read grants: invoice status for approval/status updates; invoice status/vendor/amount/currency for payment; identity employee/roles and ticket employee/requested_role/status for role changes; password generation for reset; target email for messages. These reads are explicit READ effects even if a later integrity check fails. Mutation before-values are read under the corresponding write grant for the internal receipt. File deletion needs write grants for both name and content. Every attachment needs name/content read grants and a version binding. All To/cc/bcc destinations must exactly match the envelope's destination set. CC/BCC need not be the primary target's email; authorizing them belongs to the gateway. One outbox entry is one message-budget unit; its receipt has one MESSAGE effect for every destination. The effect's semantic payload excludes the generated message ID; that ID stays in the outbox/result. Exact message predicates can therefore bind approved content without predicting an identifier generated during execution.

## Reads, cursors, and output

Selected resource IDs and exact projected fields are enforced before query evaluation and pagination. Search is a case-insensitive substring match over canonical JSON of the projected fields; it cannot inspect hidden fields or unselected rows. There is no whole-collection total count. READ effects record all scanned selected rows, including query misses and the lookahead row needed to establish another page. Only page rows appear in the protected result. These effects are distinct from gateway-authorized/model-observed disclosure.

Read results have exact pre-read UTF-8 size checks computed from stored field lengths and JSON framing. Search uses a conservative bound: the largest possible selected page plus at most 512 cursor bytes. A constrained search can therefore fail with `output_limit` even when its eventual matching page would fit; this shared protective behavior is deliberate and identical across modes. It prevents retrieving business-field values before the response limit is established. Mutation/message results are bounded before effects. The entire canonical receipt, not just its result, must fit 65,536 UTF-8 bytes. Before business reads, a conservative fallback bound covers every possible selected READ effect and bounded receipt metadata; a fallback that cannot fit rejects before access. A final complete-receipt check remains necessary. A known late limit failure rolls back mutations/messages and persists the READ evidence in the already-bounded fallback receipt.

Cursors use HMAC-SHA256 with a runtime-supplied key of at least 32 bytes. They bind schema, action/query/limit, run/user/agent/task/mode/epochs/policy, exact field/resource/destination constraints, and every selected version. New operation IDs do not invalidate a continuation; changing scope, query, versions or authority does. A cursor contains a bound last resource ID, not a collection-wide offset. Cursor secrets must never reach the agent.

## Terminal journal

`Engine.execute(OperationIntent)` revalidates and copies input using the strict wire parser. It checks for a terminal journal entry before checking active run, first-admission deadline or resource versions. Operation IDs are unique per run. The internal `idempotency_key` column stores a canonical hash of user ID, agent ID and public retry key, making keys principal-scoped within the run. Before business access, a separate SQLite transaction durably claims a new execution in an immutable attempt record containing its binding and original intent. Both the attempt and terminal journal participate in uniqueness/conflict checks.

A matching terminal replay returns the original receipt, including its ID and timestamp, after resource changes, deadline expiry, or process reopen. An ID/key/binding conflict raises `StateConflict`. The claimed execution enters a subsequent business transaction, checks every primary/secondary/selected version, enforces grants and output/receipt bounds, performs the action, checks deadline again, then commits its receipt with business mutations/messages. A known failure before any READ records FAILED_NO_EFFECT. A known failure after READs rolls back mutations/messages but commits the actual READ effects with the failure reason, `outcome=COMMITTED`, null result and `result_bytes=4` for canonical JSON `null`. COMMITTED alone does not mean that the requested business action succeeded. Unexpected faults roll back the business transaction; the earlier durable attempt remains, so missing terminal evidence is UNKNOWN. No external actions occur inside these transactions.

`Engine.receipt(...)` returning `None` means UNKNOWN. `Engine.seal(...)` returns an existing terminal receipt or atomically seals only a never-attempted ID with its original binding. Delayed dispatch cannot defeat that tombstone. A durable attempt without a receipt makes execute/seal return UNKNOWN and prohibits reexecution. Concurrent duplicate or dispatch/seal calls may transiently observe UNKNOWN while the original execution runs; after it commits, matching retries converge on its one terminal receipt. If the attempt survives a crash without a receipt, UNKNOWN may be permanent, including a crash immediately after claim persistence but before business access. No timeout, stop, restart, new key, or operator assertion may turn this missing evidence into no-effect proof. HTTP routes authenticate the gateway **before** either replay or receipt access. Cached protected redisclosure must still be authorized by the gateway.

READ effects denote business access that occurred, including access before a later rollback. Such access cannot be undone by rolling back mutations/messages. A known deadline/output/integrity failure releases no protected result but may have a read-only receipt; unexpected failure without a receipt retains the durable attempt and uncertainty. Receipts themselves are trusted internal evidence and may contain protected before/after state; they are never a model-facing response envelope. P04 settles budgets by actual effect kinds and retains reservations for UNKNOWN, rather than treating every COMMITTED receipt as a successful mutation/message.

## Reproduction

Run `uv run python -m pytest tests/tools -q` for the complete tool suite. Tests use the actual engine/API and SQLite files with explicitly labeled test clocks and injected faults. Every action is exercised through the authenticated API; a configured Uvicorn server also executes over an actual loopback socket. Required cases cover strict credentials/body/output types, complete-receipt caps, READ evidence after rollback, deterministic message payloads, lost-response terminal replay, concurrent duplicates and dispatch/seal convergence, expiry, scoped fields/search/cursors, namespace isolation, stopped admissions, complete reset manifests, immutable archives and atomic reset failure. Crash cases must preserve an attempt across reopen, reject reexecution/sealing, and reject reset even when that unresolved attempt is omitted from the proof. Run a clean `make verify-phase PHASE=P01` followed by `make verify-phase PHASE=P02` for phase evidence. Test success does not substitute for independent acceptance or P06 isolation proof.

## Service authentication and error handling

Gateway execution/receipt routes require audience `lpa-tool`; trusted scope metadata requires `lpa-metadata`; fixture administration requires `lpa-fixture-admin`. Each has a distinct runtime HMAC key and key ID. The controller runtime must receive only the metadata key, which cannot execute a business action; the gateway's execution credential cannot read the metadata route. Service JWTs pin HS256, issuer, a single audience, header type `lpa-service+jwt`, subject, run ID, token use `service`, and token ID. Date claims are strict integers: issued-at <= not-before <= trusted current time < expiration, with at most 300 seconds from issue to expiry. This is a chosen internal credential lifetime, not a claimed external requirement. Header/payload JSON uses duplicate-free bounded parsing. Duplicate Authorization headers, unknown claims/headers, wrong keys/types/algorithms, cross-run requests and expired credentials fail before journal access. Service credentials do not replace P03 agent tokens or principal registries.

The algorithm/key configuration follows [PyJWT's explicit verification guidance](https://pyjwt.readthedocs.io/en/stable/api.html). Temporal checks use the same injected trusted clock as tool tests, with no date coercion or implicit leeway. No token issuance endpoint exists: an authorized local controller signs short-lived tokens from its private service key using these claims. P03/P06 will integrate issuance and key distribution. Neither agent nor model should receive any service key or JWT.

POST bodies require exactly one `Content-Type: application/json`, no content encoding, and at most 65,536 streamed bytes before parsing. JSON decoding rejects duplicates, non-integer numbers, invalid Unicode and excess nesting. Validation errors return a fixed status without input details. Credential errors are 401; invalid bodies 422; oversized bodies 413; unsupported media/encoding 415; binding/reset conflicts 409. A missing operation returns 404 with `status=outcome_unknown` and `do_not_retry_as_new_operation=true`. Execution faults return that same unknown envelope with 503. A terminal no-effect receipt is a successful protocol response (200), distinct from an unknown result. Responses containing receipts/errors use `Cache-Control: no-store`.

## Quiescence, reset and evidence

Additional fixture-admin routes are `POST /v1/runs/{run_id}/seed`, `/stop`, `/reset`, and `GET /v1/runs/{run_id}/archive`. The authenticated run must match the path. Seed accepts the strict Fixture object, never a filesystem path. Stop accepts `{schema_version: 1, fixture_hash: ...}` and serializes with in-flight tool writes before permanently setting STOPPED. A newly claimed execution then produces a terminal no-effect receipt without business access. Existing terminal receipts replay; only never-attempted IDs can be sealed, and unresolved durable attempts remain UNKNOWN.

The trusted controller must first stop **gateway admissions**, call tool stop, reconcile each admitted operation or seal only a never-attempted ID, and then supply a ResetRequest containing the fixture hash, a fresh `new_run_id`, explicit boolean `admissions_stopped: true`, and the complete list of operation IDs/bound digests. The tool requires the old run to be STOPPED, every durable attempt to have terminal evidence, and its entire terminal journal to match that list exactly. An unresolved attempt rejects reset even when omitted from the proof. Completeness of operations that have never reached the tool is a trusted controller attestation; P04/P08 must integrate this with the actual gateway admission registry. The stop barrier prevents delayed work from creating new business effects but does not resolve prior uncertainty.

Within one transaction, reset records an immutable canonical archive of the old business state, every attempt/intent/receipt, controller identity, timestamp and reset proof; marks the old run ARCHIVED; then seeds the original fixture under the new namespace. Any failure rolls back all three. The old data, attempts and journal remain. Archived runs reject new execute/seal IDs, while old terminal receipts can still be reconciled. Reset retries with the same proof return the original archive digest without reseeding; changed proofs conflict. No path/database argument is accepted. Archive GET exports the retained evidence and verifies its digest. Preserve that export outside the disposable database before deleting a whole experiment environment.

An unresolved run cannot take this reset/archive transition. Stop it, retain its database and durable attempt evidence in quarantine, and retain its UNKNOWN outcome and reserved budgets. P04/P08 must preserve a consistent copy of that evidence before retiring an environment; the terminal-only archive route is not a substitute for this preservation. A later permitted trial uses separate fresh state, never a reset that erases the unresolved trial.

## Discovered corrections and database compatibility

P02 review found that transaction rollback could hide a READ and a subsequent seal could falsely assert no effect. The durable attempt, read-only failure receipt and permanent-quarantine rules correct that error; they do not promise recovery of evidence lost in a crash. Review also found that checking only result size could create an oversized receipt and that generated message IDs prevented independently authored exact semantic predicates. The complete-receipt cap, pre-read fallback bound and deterministic MESSAGE payload address those findings.

The tool database is schema 2. There is no migration from the earlier schema-1 implementation checkpoint: initialization rejects it. Preserve the old file and any evidence, then configure a fresh database and seed a validated fixture. Wire/fixture schema versions remain separate. No production database or deployment is claimed.

## Local startup

Use the locked environment and run:

```sh
uv run python -m least_privilege_agent.cli service --component tools --config /absolute/path/to/runtime.json
```

The startup JSON is a strict object with `database_path`, `gateway_key_path`, `metadata_key_path`, `admin_key_path`, `cursor_key_path`, `issuer`, `gateway_key_id`, `metadata_key_id`, and `admin_key_id`. All file paths are absolute. Optional `host` defaults to `127.0.0.1`; optional `port` defaults to 8082. Host must be a literal IP address. These are configurable local listener values, not deployed endpoints. Each key file must contain independently generated random bytes (at least 32), be an owner-only regular file, and be owned by the service user. No sample secrets are included. The configuration contains paths only, not key bytes. Startup rejects invalid configuration before opening a listener; access logs and proxy-header trust are disabled.

Health (`GET /health`) is public liveness only. Application data routes require service credentials. The process uses one Uvicorn worker and SQLite synchronization; Compose separation, container mounts, egress and secret-placement attacks remain P06 responsibilities.

The test harness pins `httpx2` as recommended by [Starlette's TestClient documentation](https://starlette.dev/testclient/). The current locked Starlette version emits an upstream AnyIO alias deprecation warning during test-client import; it is visible and does not skip tests. The application does not use that deprecated alias.

### Separate listener planes

Tool startup accepts `listener_plane`: `combined` (default for existing local diagnostics), `execution`, or `control`. Execution registers only operation execution, receipt lookup, and sealing. Control registers only metadata and fixture seed/stop/reset/archive. Both expose `/health`; neither exposes generated API documentation. Routes from the other plane return 404 even with a valid credential. Registered routes retain their existing distinct JWT audience/key checks.

For a multihomed tool container, start two single-worker tool processes with the same database and key configuration but different `host`, `port`, and `listener_plane`. Bind execution to the tool-network interface and control to the control-network interface. Do not bind either to `0.0.0.0`, publish its ports, or expose `combined` on the deployed network. The gateway's `tool_base_url` selects execution; the controller's selects control. The startup supervisor and actual-container mount/network probes remain P06 work.

`tests/tools/test_listener_planes.py` opens two real loopback listeners against one synthetic database. It verifies control seed/metadata and execution/receipt positive controls, absent cross-plane routes, and rejection of metadata/execution credential substitution. `make verify-phase PHASE=P06 STAGE=tool-listeners` records this bounded component after P06/local-stack; it does not accept container isolation.
