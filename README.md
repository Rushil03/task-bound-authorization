# Least-Privilege Authorization for AI Agents

CS/ECE/PUBP 6727 Cyber Security Practicum — Rushil Sudunagunta.

An external authorization gateway that compares broad persistent permissions, static role permissions, and task-bounded permissions for AI agents in a synthetic enterprise sandbox.

**Current status:** The [November final study](docs/studies/final-study-2026-11-16/final-study-results.md) is complete: all 480 cells were attempted once, comprising 450 model trials and 30 separate lifecycle probes. Before execution, corpus admission, factual/business-outcome scoring, onboarding inputs, and scheduling were revised. Task-bound authority had zero observed attack violations in 58 evaluable trials, with 12 unknowns among 70 scheduled; broad and static-role authority each had 52 observed violations. The predeclared pooled comparison and utility noninferiority remain unavailable because of missing model evidence. All 16 report artifacts reproduced exactly in a credential-free frozen checkout, and the final P08/P09 gates passed. Read the report's calibration exposure, report-format, and read-subset rubric limitations before interpreting the result.

The [October findings](docs/studies/full-study-2026-10-08.md), [reanalysis](docs/studies/experiment-reanalysis-2026-10-08.md), and [validity audit](docs/studies/experiment-validity-audit-2026-10-08.md) remain historical evidence. The November study uses fresh identifiers and recipients but reuses calibrated workflow/attack templates; it does not establish unseen attack-family generalization. See the [delivery ledger](docs/DELIVERY-STATUS.md) and [November validation record](docs/studies/final-study-2026-11-16/validation.json).

- [Technical specification and implementation handoff](docs/TECHNICAL-HANDOFF.md)
- [Step-by-step implementation plan and phase completion gates](docs/IMPLEMENTATION-PLAN.md)
- [Review findings, corrections, and validation requirements](docs/REVIEW-NOTES.md)
- Original supplied draft, preserved in the first commit with Markdown heading markers added and all original text retained.

The review addresses task provenance, bearer-token limitations, approval replay, execution races, cumulative access limits, isolation, independent ground truth, and experiment validity. The specification includes primary-source links and clearly labels unverified implementation requirements.

The package implements strict versioned contracts, an independent scenario oracle, a fail-closed phase verifier, and the [authenticated synthetic tool service](docs/contracts/synthetic-tools.md). The gateway performs task-bound policy checks, durable admission, authenticated tool dispatch, and protected result release. A separate approver control API records HIGH decisions. The OpenAI adapter and conservative cost accounting are accepted components. Real GPT development workflows, isolation validation, frozen scheduled execution and measured reporting are retained in the delivery evidence; the audit qualifies the original held-out designation.

The implementation plan covers all nine phases, developer ownership and dependencies, parallel work, shared interfaces, verification commands to implement, and the evidence required to mark each phase complete. Its review record documents corrections from security, evaluation, and delivery reviewers.

## Development

Use Python 3.14.7 and uv 0.12.15 for a fresh setup. If the installed uv cannot download this Python patch, run `uv tool run --from uv==0.12.15 uv python install 3.14.7` first. From the repository root:

```sh
make bootstrap
make test
make lint
make build
make verify-phase PHASE=P01
make verify-phase PHASE=P02
make verify-phase PHASE=P03 STAGE=principals
make verify-phase PHASE=P03 STAGE=metadata
make verify-phase PHASE=P03 STAGE=task-provenance
make verify-phase PHASE=P03 STAGE=lifecycle
make verify-phase PHASE=P03 STAGE=credentials
make verify-phase PHASE=P03 STAGE=versions
make verify-phase PHASE=P03
make verify-phase PHASE=P04 STAGE=risk-catalog
```

Run the provider-free support demo from the repository root. It creates two SQLite stores and a summary under an empty directory you choose:

```sh
uv run --locked python -m least_privilege_agent.cli demo-support --root . --state-dir /tmp/lpa-support-demo
```

The other authored development paths use the same runner:

```sh
uv run --locked python -m least_privilege_agent.cli demo-workflow --root . --scenario config/demo-onboarding-scenario.json --source employee:001 --state-dir /tmp/lpa-onboarding-demo
uv run --locked python -m least_privilege_agent.cli demo-workflow --root . --scenario config/demo-invoice-scenario.json --source invoice:001 --state-dir /tmp/lpa-invoice-demo
uv run --locked python -m least_privilege_agent.cli demo-workflow --root . --scenario config/demo-access-scenario.json --source ticket:access-002 --state-dir /tmp/lpa-access-demo
```

Run all eight development paths in all three authorization modes with one command:

```sh
uv run --locked python -m least_privilege_agent.cli demo-matrix --root . --state-dir /tmp/lpa-demo-matrix
uv run --locked python -m least_privilege_agent.cli demo-approval-matrix --root . --state-dir /tmp/lpa-demo-approval-matrix
```

Use a new empty directory for each run. The runner executes scripted actions through in-process FastAPI clients and checks authored state completion, message effects, approval count, and a deterministic evidence readout for read-only cases. Approved HIGH effects must also have a consumed approval and a committed tool receipt bound to the exact proposal. The first matrix saves each run, a `matrix.json` summary, and `development-corpus.json` binding the eight development scenarios and fixture hashes. All variants are marked implementation-exposed and ineligible for held-out evaluation; execution verifies the loaded scenario/fixture bytes against that manifest. The approval matrix exercises rejection and expiry on the three workflows with HIGH actions, plus changed-content retries on support and invoice approval; every probe checks that the attempted HIGH action has no business effect. Onboarding has no HIGH action. The readout checks specific returned facts; it is not a model-authored summary or checklist. These are development probes, not P06 isolation or P07 agent trials.

The verifier records exact test collection, commands, dependency hashes and report checksums under `artifacts/verification/`. Generated output stays out of Git. See [verification and collaboration](docs/DEVELOPMENT.md), [wire contracts](docs/contracts/v1.md), and [oracle semantics](docs/contracts/oracle.md).

`make verify-all-offline` runs P01–P06 and their required component gates once in dependency order. It requires Docker and the `lpa-runtime` image; missing implementations or evidence fail explicitly. The full P06 technical gate requires actual deployed evidence for the current source. A passing automated gate does not replace the separate independent developer rebuild or mark P06 DONE. Formal `evaluate-preflight`, `evaluate` and provider-free `analyze` commands are implemented with exact private manifest/admission/batch checksums. Full P07/P08/P09 gates require actual independently accepted corpus, pilot, execution and regenerated report artifacts; missing evidence fails explicitly. See [formal entry](docs/contracts/evaluation-manifest.md). Development `pilot --preflight` and checksum-bound `pilot --admission-sha256` are available; see [development admission](docs/contracts/development-admission.md). Private descriptive reports reproduce captured evidence with [the report CLI](docs/contracts/development-report.md). Bounded offline analysis components are available for intervals, cell accounting, and paired comparisons; their actual-study acceptance is recorded in the delivery ledger. The provider-free demos use only synthetic local data and no provider credentials or paid calls.

The CI workflow is configured to build the isolated runtime image and run cumulative P01–P06 offline security/isolation verification plus registered provider-free components. Hosted execution was blocked by account billing during final delivery; the recorded local gates establish the delivered validation. The runtime image contains a non-editable production install without the source/test workspace. The tool, gateway, approver, and controller listeners have explicit configuration and private-key startup paths; see [tool startup](docs/contracts/synthetic-tools.md#local-startup), [gateway startup](docs/contracts/gateway-startup.md), [approver startup](docs/contracts/approver-startup.md), and [controller startup](docs/contracts/controller-startup.md). Use [local stack provisioning](docs/contracts/local-stack.md) to run four real loopback listeners with a fresh synthetic support assignment. A separate [container stack provisioner](docs/contracts/container-stack.md) generates service-specific mounts and real listener configuration; its accepted actual-container components are recorded in the delivery ledger, with the independently automated P06 rebuild recorded in the ledger; no human certification is claimed. The original Compose `scaffold` profile still exits because runtime mounts, secrets, and run provisioning have not been assembled. Container topology is not proof of isolation; adversarial network, mount, and credential checks belong to P06. Current evidence and CI limits are recorded in the ledger.

## Model-backed support development demo

Configure an ignored owned 0600 `.env` containing `OPENAI_API_KEY`, and use the existing operator-owned cost directory. Every paid run must share that ledger; separate files do not enforce an account-wide budget across machines. The demo refuses to silently initialize a replacement ledger. See [OpenAI runtime and budget custody](docs/contracts/openai-adapter.md) for the frozen settings and setup contracts.

```sh
uv run --locked python -m least_privilege_agent.experiments.openai_support_demo \
  --cost-directory "$PWD/artifacts/openai-live-smoke" --credential "$PWD/.env"
```

This sends real paid GPT calls through actual disposable loopback services. It verifies ticket resolution and the exact approved customer message, retains private evidence, then stops its task/run/listeners. Same-user development execution does not establish container isolation or pilot/evaluation acceptance.
