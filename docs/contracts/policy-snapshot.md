# Complete run policy identity

A run used for gateway admission must bind the validated workflow catalog, deterministic risk catalog, and operation timeout to one stable `policy_hash`. `GatewayPolicySnapshot` records their canonical hashes and a bounded timeout. `snapshot_policy` derives that identity; `verify_task_policy` checks the current authored files, the compiled task's frozen workflow provenance, and the task/run hash before admission.

Reordering independent catalog entries preserves identity. Changing a rule, version, or timeout changes the hash and requires a new run policy identity. The synthetic P03 fixtures that use a placeholder hash remain useful for pre-gateway identity tests, but they do not satisfy this P04 admission prerequisite.

The snapshot is a component of final admission, not a decision or execution grant. The gateway must invoke the binding check while holding synchronized control and business state, then durably record its decision, budget reservation, and execution intent before any tool dispatch.
