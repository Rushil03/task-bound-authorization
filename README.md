# Least-Privilege Authorization for AI Agents

CS/ECE/PUBP 6727 Cyber Security Practicum — Rushil Sudunagunta.

A proposed external authorization gateway that compares broad persistent permissions, static role permissions, and task-bounded permissions for AI agents in a synthetic enterprise sandbox.

**Current status:** Phase 1 implementation is in progress. See the [delivery ledger](docs/DELIVERY-STATUS.md) for current work, verification evidence, and blockers. No agent experiments have run.

- [Technical specification and implementation handoff](docs/TECHNICAL-HANDOFF.md)
- [Step-by-step implementation plan and phase completion gates](docs/IMPLEMENTATION-PLAN.md)
- [Review findings, corrections, and validation requirements](docs/REVIEW-NOTES.md)
- Original supplied draft, preserved in the first commit with Markdown heading markers added and all original text retained.

The review addresses task provenance, bearer-token limitations, approval replay, execution races, cumulative access limits, isolation, independent ground truth, and experiment validity. The specification includes primary-source links and clearly labels unverified implementation requirements.

The Python package now bootstraps from a pinned runtime and dependency lock. Planned services, phase gates, and experiment commands are not working functionality until the delivery ledger records their verification.

The implementation plan covers all nine phases, developer ownership and dependencies, parallel work, shared interfaces, verification commands to implement, and the evidence required to mark each phase complete. Its review record documents corrections from security, evaluation, and delivery reviewers.

## Development

Use Python 3.14.7 and uv. From the repository root:

```sh
make bootstrap
make test
make lint
make build
```

These commands have been exercised locally. Docker/container execution and the authorization prototype remain pending.
