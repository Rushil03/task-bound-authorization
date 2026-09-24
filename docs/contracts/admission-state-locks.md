# Synchronized task/action state

`locked_task_action` is a P04 building block for the single-worker local
prototype. It acquires the control SQLite write transaction before the
business SQLite write transaction. All gateway paths that need both stores
must use this order. Controller lifecycle commands take the control lock;
business mutations take the business lock. No network call, tool dispatch,
approval wait, or model call belongs inside these transactions.

After both locks are held, the function samples the trusted clock. It reads a
digest-verified compiled task, current run/task lifecycle, and a complete P02
metadata batch from their respective transactions. It denies inactive,
expired, stopped, or wrong-configuration tasks; verifies the frozen scope;
and projects the proposed action. It samples the clock again before commit,
rolling back if the task expires while the caller holds the locks. The control
transaction commits while the business write lock is still held; the
read-only business transaction then rolls back to release that lock. A caller
must not mutate business state inside this context. Concurrent lifecycle and
business writers cannot pass these locks until the context exits. A subsequent
call must fetch new state and versions.

The returned control connection is live only inside the context. When the
caller supplies a task token and its configured `AgentCredentials`, the
context verifies the signature and expiry before acquiring the locks, then
checks the signed token against the task and lifecycle read again
inside the control transaction. It checks the token once more before the
control commit so expiry during a lock wait or during local work denies.
The credential store and clock must be the same ones used by the context.

This component does not compare an idempotency key, reserve a budget, record
a decision or intent, consume an approval, dispatch a tool, or authorize
result release. A caller must never treat the returned projection or snapshot
as an ALLOW after leaving the context. The future admission transaction must
validate all remaining gates and persist its decision and intent while still
holding these locks.
