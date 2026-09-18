# Delivery status

Updated: 2026-09-18. Current branch: `work/p01-contracts-oracle`.

## Current milestone

P01 is IN_PROGRESS. This task owns the initial A/B/C/D implementation work; no additional human developers have been assigned. Focused security, oracle and delivery reviews have been completed and findings corrected; integrated CI/container verification and final phase acceptance are pending. Repository owner: Rushil03. No implementation gate is marked DONE.

| Phase | State | Evidence / next dependency |
| --- | --- | --- |
| P01 Contracts and oracle | IN_PROGRESS | Establish runtime, contracts, oracle, and verification machinery |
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
| P01-01 | IN_PROGRESS | Locked runtime/build passes; CI/container execution pending |
| P01-02 | READY_FOR_REVIEW | Strict action/control/scenario/trace schemas and negative matrices pass |
| P01-03 | READY_FOR_REVIEW | Bounded strict JSON, canonical digests, binding/deadlines, state transitions and transport contract |
| P01-04 | READY_FOR_REVIEW | Independent predicates, three-valued outcomes, disclosure custody and retry accounting |
| P01-05 | READY_FOR_REVIEW | 12 authored traces plus role/projection/custody/retry counterexamples |
| P01-06 | IN_PROGRESS | Local gate passes; clean-commit evidence, CI and final review next |

## Environment and limitations

Python 3.14.7 has been installed using a task-invoked uv 0.12.15. The user's global uv installation was not changed. The Python 3.14 branch is supported according to the official developer guide. The official Python image `3.14.7-slim-bookworm` was resolved through the Docker registry; container build/runtime checks remain unperformed because Docker is not installed locally.

No provider credentials, real enterprise data, or paid model calls have been used. Actual API services, authorization enforcement, and experiment runs remain unimplemented.

## Checkpoint log

- Started P01 on a named feature branch; selected a supported Python minor and patch; created package/bootstrap configuration. Locked dependency installation, one runtime/import test, lint/format checks, and source/wheel builds passed locally. Commands: `make bootstrap`, `make test`, `make lint`, `make build`.

- Contract checkpoint: 80 tests passed, with all 25 actions exercised and rejection tests for duplicate keys, invalid versions, float/boolean coercion, resource mismatches, unbound secondary resources, altered authority, retry deadlines, unsafe result envelopes and invalid state transitions. Lint/format passed. Service enforcement is still pending.

- Contract review checkpoint: added explicit digest-bound tool resource/field/destination/output constraints; restricted withheld-result envelopes to safe transport correlation; aligned execute/status codes, gateway seal authority and approval resubmission with the handoff. Review findings had local parsing reproductions; service-level enforcement tests remain P02–P06. Current combined suite: 102 passed; lint/format passed.

- Oracle checkpoint: 123 tests passed with lint/format clean. Review found and corrected unclassified-effect handling, value-sensitive effects, disclosure receipt binding, and post-closure retry accounting. The oracle imports shared contracts only, with an executable dependency-boundary check. Scenario facts and goldens are test-only synthetic data; there are no experiment results. Remaining P01 work: fail-closed gate runner, evidence, CI/container bootstrap and independent integrated acceptance.

- Verification checkpoint: P01 full gate passed 158 tests across all six required groups, with four install/build/lint commands and six pytest commands recorded. This first passing gate was on a dirty tree and cannot close the phase. Negative tests prove missing implementations/commands/artifacts, empty/replaced collection, skip/xfail/xpass, timeouts, source changes, dirty prerequisites and missing/tampered transitive evidence fail. CI now uses an explicit pipefail-enabled shell. Container test execution remains pending.

- CI checkpoint: source `a43debc` passed the clean local P01 gate and CI run 35371606123, including 127 tests in the pinned container and Compose syntax validation. Full offline verification explicitly failed P02–P06 as unimplemented. A follow-up retains wheel/source build artifacts alongside gate reports and records additional offline harness/analysis commands; its local gate passes 159 tests. Fresh clean/CI evidence for that follow-up is pending.
