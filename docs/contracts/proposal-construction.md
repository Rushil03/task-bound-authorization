# Authenticated proposal construction

`prepare_task_proposal` creates one immutable task proposal for a signed task caller. It is a P04 component, not an authorization decision or an execution grant.

For a new idempotency key, the gateway verifies the task token before protected reads, takes the control write lock and then the business write lock, revalidates the token against current task and run state, reads fresh P02 metadata, checks the frozen scope and action projection, and records the resulting authority, selected fields, destinations, output cap, and resource versions. The control commit completes while the business lock is still held. The caller must use a control store matching the credential registry and a separate business database.

A signed caller retrying the same key, task, normalized action, and output cap receives the original proposal and operation ID without a metadata refresh. A changed action, cap, or task conflicts. The returned proposal is only a durable handle for later recovery or release checks: its existence does not authorize an effect, including when task authority has since ended. Invalid or expired signatures cannot obtain that handle through this function.

The exact `P04/proposal-construction` gate covers new construction, current-version binding, changed-key conflicts, invalid credentials, task completion, wrong targets, and the output cap. Durable risk decisions, budget reservation, approval, execution intent, dispatch, and release require separate implementation and verification.
