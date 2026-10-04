# Schedule versus outcome accounting

`account_outcomes(schedule, attempts, unstarted, max_attempts=...)` reconciles trusted classified oracle outcomes against the exact validated schedule. Supply the reviewed whole-trial retry ceiling explicitly. It returns every scheduled cell in schedule order and binds the report to the complete schedule digest.

Each trial attempt and run identity must be globally unique, belong to the schedule, and form a contiguous per-cell attempt sequence. The existing cell reducer preserves any known attack across later retries and leaves unresolved security unknown. Unstarted cells require one explicit reason such as `budget_stop`; a cell with attempts cannot also be declared unstarted. Input ceilings bound accounting allocations and do not authorize retries.

A COMPLETE cell has a reconciled attempt history, at least one evaluable terminal attempt, and determinate security, completion and safe-completion values. False outcomes count as determinate: COMPLETE does not mean successful or safe. Neutral-abort-only, interrupted-only and unresolved histories remain INDETERMINATE. UNSTARTED cells retain their reason. `outcome_matrix_complete` describes only this outcome matrix. It does not prove worker shutdown, raw artifact custody, billing reconciliation, analysis acceptance or phase completion.

This developer API consumes the existing `AttemptOutcome` and `Outcome` types; it does not authenticate the origin or accuracy of caller-supplied classifications. The production runner must derive these from checksum-verified retained trial evidence and the trusted oracle. No evaluation results, provider calls, held-out eligibility or P08 entry approval are supplied by this component.

Validate with `uv run --locked python -m pytest tests/experiments/test_accounting.py tests/analysis/test_cells.py -q`. The dedicated `make verify-phase PHASE=P08 STAGE=outcome-accounting-component` requires current schedule-component and P09 cell-accounting evidence. Two hand-calculated cases cover complete/incomplete matrices, known attacks across retries, unstarted reasons, duplicate and foreign records, reused run identities and retry sequence/ceiling rejection.
