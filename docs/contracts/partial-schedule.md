# Budget-limited schedule planning

Generate a private point-in-time affordability plan without provider credentials:

```sh
uv run --locked python -m least_privilege_agent.experiments.partial_schedule \
  --schedule "$TARGET_SCHEDULE" --schedule-sha256 "$TARGET_SHA256" \
  --budget "$EXISTING_BUDGET" --budget-sha256 "$BUDGET_SHA256" \
  --cost-directory "$EXISTING_SHARED_COST_DIRECTORY" \
  --max-whole-trial-attempts 1 --output "$NEW_PRIVATE_PLAN"
```

Inputs and output are owned private files. The existing shared ledger must be
present and its immutable declaration must match the budget. Unresolved holds
block planning. This command does not admit trials, reserve money, start services
or call a provider. It cannot authorize `evaluate`.

The artifact retains the entire exact target schedule and its byte checksum,
budget declaration, ledger snapshot digest, remaining conservative budget and
explicit maximum whole-trial attempts per cell. Blocks contain one scenario and
repetition across BROAD, STATIC_ROLE and TASK_BOUND. Blocks are ranked by a
canonical SHA-256 of the schedule digest, scenario, repetition and declared
algorithm; selected cells retain target execution order. Ranking precedes
collection and uses no outcomes. The largest affordable prefix of complete
blocks is selected using three times the unchanged trial cap times the whole-trial
attempt cap. Every other target cell has a PLANNED_BUDGET_EXCLUSION record.
These are planned exclusions, not evidence of executed or aborted trials.

`evaluation_authorized` and `outcome_matrix_complete` remain false, including
when the entire target is affordable. A funded subset does not establish results
or representative population inference. Later reconciliation must account for
all target identities, keep missing pairs explicit and preserve incomplete
matrix status. Execution must recheck the shared snapshot, satisfy actual P06/P07
and analysis prerequisites, and reserve each call before dispatch. A changed
ledger or source checksum makes the old affordability plan stale. Regenerating a
plan is not permission to retry a previously claimed trial or change its budget.

Verification: `make verify-phase PHASE=P08 STAGE=partial-schedule-component`.
The compact filesystem/CLI case retains a 480-cell target, verifies complete
triplets, removes a whole block for a one-micro-USD shortfall, rejects altered
partitions/stale source checksums, reproduces exact bytes and leaves real ledger
state unchanged. Formal P08 preflight and evaluation remain separate and blocked
until their prerequisites exist.
