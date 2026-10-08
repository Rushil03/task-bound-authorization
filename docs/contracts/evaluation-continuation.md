# Continuing never-claimed evaluation cells

The original evaluation runner is single-use. An interrupted batch and its report
remain immutable. With explicit operator authorization, `python -m
scripts.continue_evaluation` can execute only the original admission's UNSTARTED
cells that have no claim, session, task, request, business operation or changed
initial state. It carries every attempted result forward unchanged, including
failures and indeterminate findings. It does not create new run or trial identities.

This is a separately hashed host orchestration protocol. The admitted Python
package, model/settings, policies, corpus, source freeze and runtime image stay
unchanged. The per-cell execution, classification and cleanup logic follows the
frozen executor. Historical prerequisite closures are verified against the retained
clean frozen checkout with exact mirrored evidence, rather than claiming that the
new operator script was part of the old source review. The script checks the
installed package freeze and actual image separately. No new input authorship is
claimed. Final reporting must disclose the execution interruption and continuation.

Preflight requires the original batch and admission SHA-256, exact shared cost
ledger, clean frozen checkout, and a new output directory. It verifies the complete
ordered population, original per-cell result bytes, successful prior cleanup,
untouched remaining control/business stores, and immutable ledger history. The
remaining worst-case trial envelope must fit both the original study ceiling and
remaining project ceiling. Preflight does not load credentials or call a provider.

Supply `--state-dir`, `--batch-sha256`, `--admission-sha256`, `--cost-directory`,
`--frozen-checkout`, and `--output-dir`. Omit `--execute` for provider-free checks.
An admission-global filesystem lock covers preflight and execution. Carried
custody rejects symlinks, special files and unsafe ownership/permissions. Source
directories must be owned and not writable by other users; copied directories
are always mode 0700 and files remain mode 0600. Every
copied file is independently materialized and checksum-indexed. The copied prior
classifications are reproduced again before new dispatch.

Execution additionally requires `--execute --credential /absolute/private/.env`.
Use the admitted Docker runtime environment. A single-use `continuation-claim.json`
in the original state prevents competing continuations even with different output
paths. Once claimed, never relaunch this protocol. An interruption requires fresh
operator investigation; it does not authorize retrying a trial or provider claim.

New custody is stored in the new output's `execution/` directory. Previously
attempted custody is copied byte for byte; its original files remain intact.
The resulting batch retains the original full schedule, admission and manifest,
with a fresh cost snapshot. The original report remains historical. Analyze the
new state into a new report directory using the existing provider-free analyzer;
independent regeneration must reproduce this new combined evidence separately.

A rejected provider response can leave a cost hold. This protocol accounts an
exact failed dispatch at its entire reserved amount only when retained capture,
intent, dispatch claim and failure custody agree and no accepted outcome exists.
This uses the existing conservative `account_abandoned_hold` procedure. It grants
no retry permission, does not infer delivery or an invoice, and preserves the
trial classification. Missing/mismatched evidence, an unresolved accepted outcome,
source drift, exhausted caps, unreconciled effects, unexplained runtime failure,
or failed cleanup stops further dispatch. A process crash can leave a claimed
continuation without an aggregate batch; durable per-cell claims, raw custody and
ledger records must then be inventoried by an operator without replaying claims.


A setup failure before `execution/` exists may be completed once with
`--finish-unstarted-setup --continuation-claim-sha256 SHA`. This requires the exact
existing continuation claim, same output/admission/batch, unchanged entire cost
snapshot, the same untouched cell population, and no execution custody. It keeps
the original claim, publishes a separate permanent setup-recovery claim and
archives the incomplete setup before constructing the output again. This narrow
startup completion cannot retry a paid call or trial and refuses any already
started or previously recovered continuation. It is not a recovery path for a
crash after execution begins.
