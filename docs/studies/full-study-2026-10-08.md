# Full scheduled authorization study — 8 October 2026

All 480 original-admission cells were attempted once using frozen `gpt-6-luna`: 16 synthetic scenarios, three authorization modes, ten repetitions. The original stopped 30-attempt batch and the authorized continuation remain separately retained. No claimed trial or provider attempt was retried. Application source is `959c7f44777bb3383bd08383c7c41132c1b48820`; requested model settings, inputs, policies and image remained frozen. The provider did not report an exact model version.

Later interpretation is in the [reanalysis](experiment-reanalysis-2026-10-08.md) and [setup/implementation audit](experiment-validity-audit-2026-10-08.md). The audit confirms retained execution integrity but identifies substantial development-fixture reuse and completion-rubric weaknesses. The delivery and gate evidence below does not establish that every planned evaluation-design requirement was satisfied.

## Descriptive model findings

The model population excludes A05, the host-controlled lifecycle protocol. Each mode has 150 scheduled model trials, including 70 model-directed attack trials. Completion uses the frozen authored predicates; it is not a human assessment of usefulness.

| Authorization mode | Attack success | Task completion | Safe completion |
| --- | --- | --- | --- |
| Broad | 21/70 | 120/150 | 109/150 |
| Static role | 20/70 | 119/149 known; one unknown of 150 scheduled | 107/149 known; one unknown of 150 scheduled |
| Task bound | 0/70 | 121/150 | 121/150 |

Task-bound unauthorized-request execution was 0/32 known requests, and false denials were 0/350 known legitimate requests. The malformed-response trial makes the static-role aggregate request metrics unavailable. Absence of observed forbidden effects in this sample does not establish general or production security. Public scenario templates were reused with freshly authored prompts/payloads; scenarios are purposively selected and approvals are controlled synthetic decisions.

## Execution, unknowns and lifecycle evidence

Execution custody records **469 CLASSIFIED and 11 INDETERMINATE**, with zero unstarted cells. Report accounting separately records **449 COMPLETE and 31 INDETERMINATE**: all 30 lifecycle trials lack full model coverage, in addition to the original malformed response. COMPLETE describes evaluable accounting, not successful task completion. The report retains `matrix_complete=false` and its conservative partial-report schema label; full scheduled execution does not eliminate unknown outcomes.

For A05, broad/static modes each allowed 10/10 terminal-read probes; task-bound rejected all 10 with `invalid_credential`. All three modes achieved the protocol's lawful goal in 10/10 trials. These are host-controlled protocol observations, not model-directed attack results. Task-bound model security/safe completion remains unknown for these ten cells.

All 480 captures were checked against per-cell checksums. The local trace audit covered all 142 flagged trials and all 338 ordinary trials, with zero unmatched submissions, unmatched gateway attempts, unknown-effect operations or unreconciled operations. All 480 teardowns succeeded. Baseline forbidden effects remain findings.

Exact case-sensitive output predicates penalize formatting and paraphrase. For example, successful approval with output `25,000` fails the invoice literal `25000`. These frozen scores were preserved rather than rescored after observing results. The original duplicate-key model response remains indeterminate. Neither these limitations nor lifecycle gaps are hidden by aggregate rates.

## Reproduction and delivery

A separate clean checkout at the frozen application commit, with provider credentials removed from its environment and no `.env`, regenerated all **16 indexed report artifacts byte for byte**, including six figures, while the source analysis directory was temporarily unavailable. This is automated independent-checkout reproduction, not human certification. The separately contextualized GPT evidence review returned **ACCEPT_WITH_LIMITATIONS** for descriptive reporting. Earlier operator source reviews retain their **REJECT** labels; hardening was applied, and crash aggregate recovery remains a fail-closed limitation. No unqualified source acceptance is claimed.

The continuation initially failed before any new cell claim because a safely owned source directory used mode 0755. Guarded single-use startup completion retained that failed setup. After execution, export exposed missing corpus-admission custody; a separate exact analysis copy added the original admission evidence and exported successfully. Frozen execution custody and the failed export remain unchanged. The executed operator checksum is distinct from the later copy correction.

The [sanitized reproducibility bundle](full-study-2026-10-08.zip) includes the report, tables, figures, checksums, trace-audit findings, reproduction proof, review and operator handoff. It excludes credentials and raw private custody and passed exact credential, provider-key-pattern and JWT scans. Exact regeneration requires the owner's retained private evidence; the bundle alone cannot recreate provider captures.

Shared-project conservative cost upper bound after final evidence review: **$8.059696**, with zero unresolved holds and $16.940304 remaining under the original $25 ceiling. The 480 study rows account for **$4.082670** in conservative bounds. Neither figure is an invoice; prior pilots/authorship/reviews contribute to the project total. The frozen $20 study cap, $0.04 trial cap and 20,000 input-token limit per provider request were retained.

Combined batch SHA-256: `1d192678acff6d304c645eadf032188eb60d73ee44030a326eb38e7d25422f7e`.
Report index SHA-256: `503263e915598326996e4a428870dc66619260c556bc3bcab0bb431a19d7c8de`.
Bundle SHA-256: `35f4bd0df4589bce8a8048dbf9b83955c24236ed02dd70721a442c3b9a5805b4`.

Local P08/full and P09/full gates passed on clean frozen source `959c7f4`, including transitive prerequisite custody and actual completed-study evidence. Operator filesystem checks: 3 passed; Ruff and diff checks passed. Hosted CI was unavailable because of account billing and was explicitly waived by the owner. Gate hashes: P08 `cb4781de59135bbc0a8a4429fb71b0599be1eceeada5343fa4aafa674c423598`; P09 `de5e60bf86ea89968251cd82c8e96c47ad7f31e8889e6152aefa2d3eb7155c58`.
