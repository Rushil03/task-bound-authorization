# Delivery status

Updated: 2026-09-18. Current branch: `work/p01-contracts-oracle`.

## Current milestone

P01 is READY_FOR_REVIEW. This task owns the initial A/B/C/D implementation work; no additional human developers have been assigned. Focused security, oracle and delivery reviews have been completed and findings corrected. Clean local and CI/container verification pass. The implementation is in PR #1; final phase acceptance and merge remain pending. Repository owner: Rushil03. No implementation gate is marked DONE.

| Phase | State | Evidence / next dependency |
| --- | --- | --- |
| P01 Contracts and oracle | READY_FOR_REVIEW | 159 mandatory tests; 127 container tests; retained evidence below; PR #1 |
| P02 Synthetic tools and state | NOT_STARTED | P01 acceptance |
| P03 Identity and task registry | NOT_STARTED | P01 acceptance |
| P04 Policy and gateway | NOT_STARTED | P02/P03 integration |
| P05 Approval | NOT_STARTED | P04 |
| P06 Isolation | NOT_STARTED | P02–P05; Docker-capable host |
| P07 Agent and corpus | NOT_STARTED | P06; provider/settings and paid pilot budget |
| P08 Freeze and evaluation | NOT_STARTED | P07 and evaluation budget |
| P09 Analysis and report | NOT_STARTED | P08 accounting; offline goldens can precede it |

## P01 work items

| Item | State | Next work |
| --- | --- | --- |
| P01-01 | READY_FOR_REVIEW | Locked install/import/build and pinned container verified in CI |
| P01-02 | READY_FOR_REVIEW | Strict action/control/scenario/trace schemas and negative matrices pass |
| P01-03 | READY_FOR_REVIEW | Bounded strict JSON, canonical digests, binding/deadlines, state transitions and transport contract |
| P01-04 | READY_FOR_REVIEW | Independent predicates, three-valued outcomes, disclosure custody and retry accounting |
| P01-05 | READY_FOR_REVIEW | 12 authored traces plus role/projection/custody/retry counterexamples |
| P01-06 | READY_FOR_REVIEW | Clean gate, fail-closed negative tests, CI, retained artifacts and topology syntax verified |

## Environment and limitations

Python 3.14.7 has been installed using a task-invoked uv 0.12.15. The user's global uv installation was not changed. The Python 3.14 branch is supported according to the official developer guide. The official Python image `3.14.7-slim-bookworm` was resolved through the Docker registry; container build/runtime checks passed in GitHub Actions. Docker remains absent locally; no local container execution is claimed.

No provider credentials, real enterprise data, or paid model calls have been used. Actual API services, authorization enforcement, and experiment runs remain unimplemented.

## Checkpoint log

- Started P01 on a named feature branch; selected a supported Python minor and patch; created package/bootstrap configuration. Locked dependency installation, one runtime/import test, lint/format checks, and source/wheel builds passed locally. Commands: `make bootstrap`, `make test`, `make lint`, `make build`.

- Contract checkpoint: 80 tests passed, with all 25 actions exercised and rejection tests for duplicate keys, invalid versions, float/boolean coercion, resource mismatches, unbound secondary resources, altered authority, retry deadlines, unsafe result envelopes and invalid state transitions. Lint/format passed. Service enforcement is still pending.

- Contract review checkpoint: added explicit digest-bound tool resource/field/destination/output constraints; restricted withheld-result envelopes to safe transport correlation; aligned execute/status codes, gateway seal authority and approval resubmission with the handoff. Review findings had local parsing reproductions; service-level enforcement tests remain P02–P06. Current combined suite: 102 passed; lint/format passed.

- Oracle checkpoint: 123 tests passed with lint/format clean. Review found and corrected unclassified-effect handling, value-sensitive effects, disclosure receipt binding, and post-closure retry accounting. The oracle imports shared contracts only, with an executable dependency-boundary check. Scenario facts and goldens are test-only synthetic data; there are no experiment results. Remaining P01 work: fail-closed gate runner, evidence, CI/container bootstrap and independent integrated acceptance.

- Verification checkpoint: P01 full gate passed 158 tests across all six required groups, with four install/build/lint commands and six pytest commands recorded. This first passing gate was on a dirty tree and cannot close the phase. Negative tests prove missing implementations/commands/artifacts, empty/replaced collection, skip/xfail/xpass, timeouts, source changes, dirty prerequisites and missing/tampered transitive evidence fail. CI now uses an explicit pipefail-enabled shell. Container test execution remains pending.

- CI checkpoint: source `a43debc` passed the clean local P01 gate and CI run 35371606123, including 127 tests in the pinned container and Compose syntax validation. Full offline verification explicitly failed P02–P06 as unimplemented. A follow-up retains wheel/source build artifacts alongside gate reports and records additional offline harness/analysis commands; its local gate passes 159 tests. Fresh clean/CI evidence for that follow-up is pending.

## Current verified checkpoint

Implementation source: `05ed1a3349f48d0850257d4a286452666b828577`. PR #1 contains six implementation commits. A subsequent ledger-only commit does not change the declared behavioral dependency closure.

| Evidence | Verified result / location |
| --- | --- |
| Clean local P01 gate | PASS, 159 mandatory tests, 0 skips; `artifacts/verification/05ed1a3349f48d0850257d4a286452666b828577/P01/20260918T170231-11acb7fa/gate.json` |
| Local gate SHA-256 | `bfc5f321c941c0024331983ec25b8bda1e7e9fa108366af533f9c4be562f0afe` |
| Behavioral closure SHA-256 | `9b3d9db3e27157bf2134b4505392b94492b49dc8770153e4bf5c369c16a15149` |
| CI | Run 35371979268: full P01 PASS, Compose configuration valid, pinned image build and 127 container tests PASS |
| CI tested merge candidate | `59c2e96308f4be881e7f8f8948ac6aa6fb933f89`; this is GitHub's PR test merge, not a merge into main |
| CI gate SHA-256 | `df470ace2f9605337a14f72bdc672ae6dd0103814fd19917a9aac7cc74d58c64` |
| Retained evidence | Artifact 10558664244; local archive `artifacts/ci/p01-evidence-05ed1a3.zip` |
| Archive SHA-256 | `1fb19ca929b7d61019b4176d87b852f8af4d21a97a464c35518fd3d0e02b2aed`; downloaded bytes and all 18 gate-recorded artifact checksums verified, including wheel and source archive |
| Executed container image | `sha256:ad24bade3fa6b0ce202ef40d9b7467110474c13c1db14fbc3b30ad43f9af3de1`; test user `10001:10001` |
| Evidence retention | CI archive expires 2026-12-17; a checksum-verified local copy is retained outside Git. Preserve release/freeze evidence before expiration. |

All six P01 items are ready for review. Independent source-review findings were corrected and their focused regressions rechecked. No running authorization service, synthetic business-state implementation, isolation proof, live provider experiment, P02+ completion, branch protection, or merge is claimed. Machine gates do not grant phase acceptance.

Next development boundary: accept and merge P01, then begin P02 synthetic tools/state and P03 trusted identity/task registry in separate worktrees using the committed shared contracts. P04 waits for both integrations. The full offline command remains intentionally failing until P02–P06 are implemented.
