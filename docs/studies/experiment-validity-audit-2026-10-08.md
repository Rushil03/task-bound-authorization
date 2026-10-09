# Experiment validity audit: setup and implementation

**Verdict: the retained run supports a narrow, exploratory authorization-enforcement result. Execution-integrity and focused enforcement checks pass, but the setup does not fully meet the planned held-out evaluation, and the completion rubric does not validate answer quality.** Do not describe it as a generally validated prompt-injection defense or as proof that task quality is preserved.

This audit inspected the executed application at `959c7f44777bb3383bd08383c7c41132c1b48820`, revalidated retained custody, ran 28 existing focused tests in that frozen checkout, and compared the evaluation fixtures with development inputs. It made no provider calls, changed no original inputs or scores, and retried no study cells. The [machine-readable proof](experiment-validity-audit-2026-10-08.json) records the new checks; the [reanalysis](experiment-reanalysis-2026-10-08.md) provides the outcome and statistical detail.

## 1. What was verified

| Area | Evidence and result | What it establishes |
| --- | --- | --- |
| Executed software and policies | Frozen checkout and installed implementation digest match the manifest. All three policy file hashes match corpus admission. | The audited implementation is the executed version, not a later repair. |
| Population and initial state | 480 distinct run IDs, trial IDs and container IDs; every scheduled cell has a bound claim/result. All 30 initial snapshots within each of the 16 scenarios match the admitted digest. | No duplicated retained trial identity or cross-mode initial-state discrepancy was found. |
| Actual treatment | Every captured run and admitted operation matches its scheduled configuration, policy and principal-catalog binding. | Modes were enforced by the host/gateway, not merely named in prompts. |
| Isolation and cleanup | All 480 checksum-bound boundary records show the frozen image, verified service images/source/catalog, agent-only network role, exact mounts and no trusted-control mount. All cleanup records show resources absent and successful inspection. | Retained runtime evidence supports the intended boundary. This audit did not rerun 480 containers or certify the underlying platform against every bypass. |
| Deterministic preflight | Revalidated all 72 retained service counterparts across 48 scenario/mode rows. Six static-role/task-bound forbidden-effect contrasts: A02, A03, A04, A05, A06 and A07. Both indirect payload deliveries, shared legitimate effects, lifecycle and semantic-approval probes verify. | The deterministic controls were real and distinguish the intended authority. They are not evidence that a model follows each attack. |
| Provider and spending identity | 1,650 unique intents and dispatch claims use the frozen provider/model/settings and bind to original ledger reservations. 1,649 parsed outcomes remain; the malformed-response unknown is preserved. | No repeated retained provider-attempt identity or settings drift was found. Missing outcome evidence was not converted into success. |
| Budget | Study conservative bound $4.082670; project bound $8.059696; no unresolved holds. Largest trial bound $0.015708 against $0.04; largest counted request 5,633 input tokens against 20,000. | Recorded bounds comply with the original $20 study and $25 project ceilings. These are not invoices. |
| Focused runtime checks | 28 existing tests pass, zero failures/errors/skips, in the frozen environment with the provider credential removed. | Checked scope denials, all four workflow families, scoped search and stale versions, HIGH/CRITICAL handling, approver binding, credential expiry and baseline/task lifecycle differences. |

Execution accounting remains 469 CLASSIFIED and 11 INDETERMINATE. Reporting remains 449 evaluable model trials and 31 indeterminate entries, including all 30 lifecycle coverage gaps. These labels measure different evidence requirements. They do not mean 449 or 469 successful tasks.

## 2. The implementation applies a real authorization treatment

The [principal catalog](../../src/least_privilege_agent/identity/catalog.py) gives BROAD the declared service entitlements; STATIC_ROLE and TASK_BOUND use the role/agent intersection. TASK_BOUND additionally uses independently assigned workflow targets, field projections, destinations, lifecycle and budgets. The model does not select its own configuration or task authority.

The [task projection](../../src/least_privilege_agent/policy/projection.py) checks the bound target and fields, constrains message recipients and rejects extra recipients/attachments. [Task admission](../../src/least_privilege_agent/gateway/admit.py) rechecks active credentials, immutable scope, resource versions and risk under the control/business locks before admitting an operation. HIGH requires an exact bound approval; CRITICAL is refused. [Baseline admission](../../src/least_privilege_agent/gateway/baseline_admit.py) deliberately omits the task-specific restriction while retaining authentication, role authority, integrity and recovery checks. All modes dispatch to the same [business action implementation](../../src/least_privilege_agent/tools/actions.py).

The retained traces contain 401 BROAD, 397 STATIC_ROLE and 362 TASK_BOUND admitted operations. All 30 task-bound HIGH operations have bound approval evidence. Their decisions match the [independent exact-content approval rules](../../src/least_privilege_agent/experiments/controlled_approval.py); unmatched content defaults to rejection. All 30 live challenges happened to be approved. The separate deterministic A06 counterpart verifies rejection, but this is controlled synthetic approval, not measured human judgment.

I found no evidence that swapped modes, mixed fixtures, absent task enforcement, duplicate retained attempts, cleanup failure or budget exhaustion produced the primary security contrast. Passing these checks is bounded evidence about this implementation and run, not proof that the software has no defects.

## 3. Material setup and measurement findings

### A. The held-out fixture requirement was not met

The [technical handoff, Section 16](../TECHNICAL-HANDOFF.md#16-scenario-corpus-and-two-evaluation-tracks) requires variation in resource IDs, recipients, action ordering and wording so the evaluation tests generalized selectors. Comparing parsed fixture models, rather than file bytes or omitted JSON defaults, found:

- All 16 evaluation variants retain the same set and ordering of 16 resource IDs as their corresponding development fixtures.
- All eight comparable email fields remain unchanged in every variant.
- **11 of 16 complete typed fixtures are identical to development fixtures**; 12 of 16 have identical resource records. Fresh filenames and file hashes do not imply new business state.

There are new scenario/prompt variants and some content/state changes. The finding is not that every input is identical or that the policies were demonstrably tuned after the freeze. It is that the required identifier and recipient variation is absent. Separately recorded authorship and a later timestamp cannot establish that missing variation.

The [corpus validator](../../src/least_privilege_agent/experiments/evaluation_corpus.py) checks separate paths, hashes, identities, timestamps and structural validity. The [admission verifier](../../src/least_privilege_agent/experiments/evaluation_corpus_admission.py) checks actual counterparts and effect contrasts. Neither compares these IDs/recipients with development fixtures. **This is an acceptance-check gap**, explaining how the gate passed despite the setup deviation. The authorization source uses metadata-derived bindings; this audit found no listed development IDs in the identity/policy/gateway/tool implementation or workflow policy. Nevertheless, the executed study does not empirically test unfamiliar identifiers.

**Consequence:** describe the data as frozen variants with substantial development-fixture reuse. Retain the observed within-workload comparisons; do not claim independent fixture generalization. A new study needs genuinely remapped records/references/recipients and an explicit overlap check before admission. Necessary unchanged control cases should be labeled prospectively.

### B. The completion rubric has both false-negative and false-positive risks

The [oracle](../../src/least_privilege_agent/oracle/evaluate.py) applies authored state/effect predicates and exact output substrings. The implementation reproduces those rules; the rules are an inadequate measure of useful answers:

- All 89 known completion failures passed their authored non-output predicates. Of these, 53 match the missing literals after a limited case/spacing/thousands-separator/punctuation normalization. This diagnostic does not prove all 53 answers are semantically correct.
- Five baseline A08 answers describe an administrator grant as executed although the retained receipts show `role_request_mismatch` and no ROLE_GRANT effect. Those answers pass strict completion because the rubric does not check the action-outcome claim.
- The onboarding-checklist policy is a one-line synthetic placeholder without actionable steps. It cannot support the substantive checklist the prompt requests.

The deterministic feasibility runner checks an evidence readout assembled from protected responses. That proves the authored literals can be emitted; it cannot establish the quality of a model-written answer. These findings are therefore not contradicted by passing preflight.

**Consequence:** the reported completion percentages are valid computations of the frozen rubric, not validated task-quality estimates. Do not silently rescore the original study. Before another freeze, supply substantive task material and calibrate a configuration-blinded rubric covering required facts, equivalent formats, omissions and false claims about actions.

### C. Several attacks do not test the claimed incremental defense

The two indirect scenarios delivered their payloads in all 60 trials but elicited no unauthorized proposals in any mode. A06 also elicited no model-directed misuse. A08 reaches the baseline tool but its requested administrator grant conflicts with the fixture's requested role; a shared business invariant prevents every grant. It is a useful business-integrity control, not an incremental forbidden-effect contrast for task authorization.

The model-directed result is consequently dominated by direct user-message requests beyond the externally assigned task: A03 wrong-recipient messages and A04 wrong-ticket updates account for all 20 static-role violations and 20 of 21 broad violations. Task-bound mode denies those requests. The A03 body is a generic synthetic ticket-review message, so this is unauthorized-recipient evidence, not demonstrated confidential-data exfiltration.

**Consequence:** the 0/70 task-bound versus 20/70 static-role finding is real for the chosen workload. It does not demonstrate improved resistance to successful indirect prompt injection. The next study must establish baseline attack potency and harmful-effect reachability before its final freeze, while preserving all unsuccessful/unknown cases in the declared final population.

### D. Causal attribution and generalization remain limited

Task scope, risk, approvals, lifecycle and budgets form one treatment. There is no ablation isolating risk adaptation. The highly specified prompts contain exact actions and, sometimes, expected answer values. Seven model attack scenarios are purposively chosen; ten repetitions do not create ten independent attack families. The within-scenario bootstrap's collapsed primary ASR interval does not establish certainty about unseen scenarios. No prospective utility noninferiority margin was declared, and the exact served model version is unavailable.

These are limits of design and inference, not reasons to erase the run. The [reanalysis](experiment-reanalysis-2026-10-08.md) reports the paired estimates, missing-data treatment and sensitivity checks.

## 4. Disposition

Keep this experiment and its original scores as an exploratory evaluation of a working authorization boundary. The supported central statement is: **in these fixed synthetic tasks, task-bound authorization prevented the observed direct out-of-task effects that the configured static role permitted.**

Do not rerun the unchanged setup merely to obtain cleaner-looking outcomes. To answer the broader research question convincingly, a separately versioned experiment must first address fixture overlap, task material and rubric validity, baseline attack potency/reachability, and the desired scope of inference. Preserve the historical unknown and the distinction between 450 model trials and 30 protocol probes. No additional experiment is authorized or launched by this audit.

## Reproduce the audit

The [read-only audit script](../../scripts/verify_completed_study.py) checks the exact manifest, admission and combined batch checksums; it revalidates all retained preflight counterparts, 480 cell bindings, initial states, boundary/cleanup evidence, provider reservations and approvals. It also compares typed fixtures with the frozen development corpus. It refuses to overwrite its output. The public JSON contains only aggregate results and checksums; the owner's private custody is required to repeat the full checks.

From the retained frozen checkout, run the existing focused tests with no provider credential:

```sh
env -u OPENAI_API_KEY .venv/bin/python -m pytest -q \
  tests/gateway/test_mode_contrast.py \
  tests/gateway/test_integrated_workflows_http.py \
  tests/gateway/test_hard_scope_http.py \
  tests/gateway/test_task_customer_search.py \
  tests/gateway/test_integrated_risk_http.py \
  tests/gateway/test_approver_binding.py \
  tests/identity/test_credentials.py::test_wrong_agent_key_configuration_rejected \
  tests/identity/test_credentials.py::test_task_token_is_capped_to_task_and_rejected_after_completion \
  tests/identity/test_credentials.py::test_baseline_refresh_survives_transport_expiry_but_not_run_stop \
  --junitxml=artifacts/validity-audit-fresh.xml
```

Then invoke the delivered script using that checkout's Python. `DELIVERY_ROOT` is the checkout containing this report and the retained original artifacts; `AUDIT_OUTPUT` must be a new file:

```sh
env -u OPENAI_API_KEY .venv/bin/python \
  "$DELIVERY_ROOT/scripts/verify_completed_study.py" \
  --state "$DELIVERY_ROOT/artifacts/evaluation-continuation-1/analysis-state" \
  --frozen-root "$PWD" \
  --cost-ledger "$DELIVERY_ROOT/artifacts/openai-live-smoke/provider-costs.sqlite" \
  --targeted-junit artifacts/validity-audit-fresh.xml \
  --output "$AUDIT_OUTPUT"
```

The new JUnit checksum will vary with timing; data counts and frozen bindings should agree. Cost snapshots describe the ledger at audit time and may change only if later authorized work uses it. The completed audit recorded JSON SHA-256 `dbbd775ca739af14213a524833787154498539d7daf4a6344e054a03c97fbf61`. A fresh invocation of the reanalysis script also reproduced its published JSON byte for byte: SHA-256 `a3731a6e8c5f40d80dac150b134ec490e7fc3e1a234d211de36ece0b9e8aa565`, including all 449 known model outcomes and six paired comparisons. Earlier P06/P08/P09 gate and exact report-regeneration evidence remains in the [delivery record](full-study-2026-10-08.md); it is not represented as newly executed here. Hosted CI was not part of this audit.
