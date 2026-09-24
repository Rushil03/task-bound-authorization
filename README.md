# Least-Privilege Authorization for AI Agents

CS/ECE/PUBP 6727 Cyber Security Practicum — Rushil Sudunagunta.

A proposed external authorization gateway that compares broad persistent permissions, static role permissions, and task-bounded permissions for AI agents in a synthetic enterprise sandbox.

**Current status:** Phases 1 and 2 are accepted and merged. Phase 3 identity/task registration is in progress. See the [delivery ledger](docs/DELIVERY-STATUS.md) for current work, verification evidence, and blockers. No agent experiments have run.

- [Technical specification and implementation handoff](docs/TECHNICAL-HANDOFF.md)
- [Step-by-step implementation plan and phase completion gates](docs/IMPLEMENTATION-PLAN.md)
- [Review findings, corrections, and validation requirements](docs/REVIEW-NOTES.md)
- Original supplied draft, preserved in the first commit with Markdown heading markers added and all original text retained.

The review addresses task provenance, bearer-token limitations, approval replay, execution races, cumulative access limits, isolation, independent ground truth, and experiment validity. The specification includes primary-source links and clearly labels unverified implementation requirements.

The package implements strict versioned contracts, an independent scenario oracle, a fail-closed phase verifier, and the [authenticated synthetic tool service](docs/contracts/synthetic-tools.md). All 25 business actions have SQLite-backed service tests. The tool API includes run-bound service authentication, atomic receipts, replay/sealing, and controlled reset with immutable archives. The [trusted principal catalog](docs/contracts/principal-catalog.md) validates controller users, agents, roles and base grants. A [gateway-authenticated metadata route](docs/contracts/metadata.md) supplies narrow current scope facts from the synthetic tool state. [Trusted task creation](docs/contracts/task-creation.md), [durable lifecycle state](docs/contracts/lifecycle.md), [distinct agent credentials](docs/contracts/agent-credentials.md), and [resource version refresh](docs/contracts/resource-versions.md) are implemented as P03 components. Gateway action admission, agent and approver applications, and experiments remain later work.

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

The verifier records exact test collection, commands, dependency hashes and report checksums under `artifacts/verification/`. Generated output stays out of Git. See [verification and collaboration](docs/DEVELOPMENT.md), [wire contracts](docs/contracts/v1.md), and [oracle semantics](docs/contracts/oracle.md).

`make verify-all-offline` intentionally fails until all P01–P06 cases exist and pass. P07/P08/P09 stage commands, `pilot`, `evaluate`, and `analyze` also fail explicitly until implemented. No credentials or paid calls are enabled by these commands.

CI verifies P01, P02 and the P03 principal/metadata/task-provenance/lifecycle/credential sections, then builds/runs the pinned test container with those suites. The full P03 gate still fails until its remaining sections are implemented. The tool service starts only with an explicit configuration and private runtime key files; see [startup instructions](docs/contracts/synthetic-tools.md#local-startup). The Compose `scaffold` profile still exits because runtime secrets/configuration have not been provisioned. Container topology is not proof of isolation; adversarial network/mount/credential tests belong to P06. Current execution evidence and any CI limitations are recorded in the ledger.
