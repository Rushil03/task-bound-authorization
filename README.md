# Least-Privilege Authorization for AI Agents

CS/ECE/PUBP 6727 Cyber Security Practicum — Rushil Sudunagunta.

A proposed external authorization gateway that compares broad persistent permissions, static role permissions, and task-bounded permissions for AI agents in a synthetic enterprise sandbox.

**Current status:** reviewed technical specification. The prototype and experiments have not been implemented or run.

- [Technical specification and implementation handoff](docs/TECHNICAL-HANDOFF.md)
- [Step-by-step implementation plan and phase completion gates](docs/IMPLEMENTATION-PLAN.md)
- [Review findings, corrections, and validation requirements](docs/REVIEW-NOTES.md)
- Original supplied draft, preserved in the first commit with Markdown heading markers added and all original text retained.

The review addresses task provenance, bearer-token limitations, approval replay, execution races, cumulative access limits, isolation, independent ground truth, and experiment validity. The specification includes primary-source links and clearly labels unverified implementation requirements.

The current repository contains documentation only. Planned files, commands, runtime choices, and results described in the specification are not claims of existing functionality.

The implementation plan covers all nine phases, developer ownership and dependencies, parallel work, shared interfaces, verification commands to implement, and the evidence required to mark each phase complete. Its review record documents corrections from security, evaluation, and delivery reviewers.
