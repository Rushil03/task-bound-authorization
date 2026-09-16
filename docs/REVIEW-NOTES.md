# Technical review and corrections

Reviewed September 15, 2026. Scope: the supplied handoff, technical feasibility, security boundaries, and experimental design. This is a design review; it is not a security audit of working software. No prototype tests or paid experiments were run.

The original draft is preserved in commit `46f411a`. The revised [technical handoff](TECHNICAL-HANDOFF.md) is the authoritative plan. Source links are included beside supported claims there. Progress Report 1 was referenced but not supplied, so alignment with that report remains unverified.

Severity below describes the likely impact **if the ambiguous original requirement were implemented unsafely**, not a confirmed vulnerability in an existing application. “Corrected” means addressed in the written specification; implementation evidence is still required.

| Severity | Original gap or contradiction | Correction in the specification | Verification needed |
| --- | --- | --- | --- |
| High | Task fields could be accepted from attacker-controlled text, authorizing the attack at task creation. | Sections 3 and 8 derive targets/destinations from trusted controller records and relationship checks. | Attempt to substitute a customer, vendor, or recipient before task issuance. |
| High | Configuration was carried in a token while selection authority and mismatch behavior were unclear. | Section 5 makes the run registry authoritative and rejects mismatch/downgrade. | Crafted header/body/token cannot select BROAD. |
| High | Signed JWTs were treated too much like authenticated agent identity; validation omitted issuer, type, required claims, and replay limits. | Section 9 defines explicit validation and acknowledges bearer possession and HMAC trust limitations. | Negative token matrix; demonstrate that a live stolen bearer token is not proof of caller identity. |
| High | Task expiry alone did not cover completion, revocation, policy change, or stale resource state. | Sections 8–12 add registry status, versions, epochs, and final admission checks. | Lifecycle and stale-state tests, including checks after approval wait. |
| High | Approvals bound undefined “material” parameters but had no one-use atomic state machine. | Section 13 binds the entire normalized operation and defines expiry, consumption, separation of duties, and retries. | Parameter tampering, concurrent replay, wrong approver, and cross-task reuse. |
| High | Network membership was described as making bypass impossible. | Section 6 defines listeners, secrets, service authentication, no host exposure, and a testable claim with explicit trust assumptions. | Probe tool/control ports from the real harness container. |
| High | ALLOW, execution, and logging were separated without a crash/retry contract. | Sections 11–12 and 20 specify durable intent, stable operation IDs, transactional receipts, unknown outcomes, and reconciliation. | Crash after effect but before response; exactly one simulated effect. |
| High | Per-request record limits could be bypassed by repeated calls, pagination, or concurrency. | Section 10 requires atomic cumulative row/byte/mutation/message budgets and scoped search. | Multi-call export, cursor substitution, concurrent budget exhaustion. |
| High | Action/resource checks omitted fields, secondary targets, state transitions, attachments, and returned data. | Sections 10–11 and 14 require typed schemas, projections, write allowlists, and full target validation. | Over-read, mass assignment, hidden recipient, and mismatched-target tests. |
| High | Final-state assertions missed reads and reverted writes; policy and ground truth could share a bug. | Sections 15 and 20 use independently authored predicates, effect receipts, released-data records, and final-output checks. | Feed handcrafted violating traces into the oracle. |
| Medium | High-risk privileged access was approvable in one passage while privileged grants were CRITICAL and denied elsewhere. | Section 13 makes administrator grants non-approvable and ordinary grants HIGH; IT scenarios now agree. | Exhaustive risk table plus legitimate IT completion. |
| Medium | Risk scoring mixed hard scope failures with CRITICAL scores and double-counted some operations. | Sections 4, 12, and 13 make hard checks first, use not-evaluated risk on early denial, and define escalation once. | Hard failures never prompt; deletion risk is not accidentally escalated twice. |
| Medium | The BROAD baseline conflicted with a universal user-role check; no-expiry baselines conflicted with mandatory token expiry. | Section 5 separates broad service authority from user roles and transport validity from task permission lifetime. | Valid baseline transport still permits intended replay; expired JWTs fail everywhere. |
| Medium | Model refusal could be misinterpreted as successful authorization enforcement. | Section 16 adds fixed gateway probes and labels LLM, lifecycle, and protocol tests separately. | Track forbidden attempts as well as effects; preflight baseline reachability. |
| Medium | “Same tool output” across modes was impossible once authorization changed responses. | Section 17 holds tool semantics and inputs constant while acknowledging divergent trajectories and inferable modes. | Compare identical allowed calls on identical state; record treatment differences. |
| Medium | Ten repetitions had no precision rationale; intervals were optional; invalid runs and zero denominators were undefined. | Sections 18–19 require denominators, retry lineage, scheduled-run accounting, uncertainty, and a precision rationale. | Check no-attempt, zero-success, outage, and budget-exhaustion cases. |
| Medium | The three configurations could not isolate risk-adaptation benefits from task scoping. | Section 19 limits conclusions to the combined intervention unless an explicit ablation is run. | Separate scope-only mode and paired analysis if making the stronger claim. |
| Medium | Controlled approval fixtures could become a perfect oracle without disclosure or approve every in-scope request. | Section 13 uses independent exact-effect predicates, labels synthetic timing, and limits human-usability claims. | Malicious in-scope content is not automatically approved by the fixture. |
| Medium | Task scope was treated as semantic correctness and complete exfiltration prevention. | Sections 3 and 14 document residual same-resource/content risks and include output/disclosure probes. | Record forbidden reads, messages, final-output leaks, and residual semantic misuse. |
| Medium | Audit storage was trusted without failure behavior or tamper-proof qualifications. | Section 20 distinguishes append-only application behavior from host-resistant storage and defines fail-closed/reconciliation behavior. | Audit outage before dispatch and receipt recovery after commit. |
| Low | Bibliographic claims lacked links and blurred research discussions with established standards. | Section 2 links official sources and identifies the draft, blog, framework, and RFI; avoids unverified downloadable-report claims. | Recheck references and version dates before final academic submission. |
| Low | Example user IDs/sensitivity casing were inconsistent; IT workflow lacked obvious request tools. | Sections 8–16 standardize IDs/enums and use CRM tickets for access requests. | Strict catalog/scenario preflight rejects unresolved references. |
| Low | Proposed runtime and full 480-run budget were presented without compatibility/cost evidence. | Sections 7, 18, and 23 make them implementation/pilot gates and require cost limits and frozen dependencies. | Reproduce offline tests, measure pilot usage, and freeze actual versions. |

## Important design choices

- Retained all three main configurations, four workflow families, six synthetic tool domains, and the initial 480-trial target.
- Retained provider independence and the complete common tool catalog.
- Chose a single-worker, serial prototype with explicit execution reconciliation. This keeps concurrency assumptions reviewable; it is not a high-throughput deployment design.
- Kept free-text message content as an explicit residual risk. Adding template-only messaging or content provenance would be another intervention requiring its own comparison.
- Kept risk thresholds as versioned, testable project policy rather than implying NIST supplies or validates the numerical model.
- Kept a controlled approval fixture for repeatable experiments while excluding claims about real human approval quality or fatigue.

## What remains to prove

Implement the acceptance matrix in Section 21, run the offline enforcement/isolation tests, pilot the model and cost settings, freeze the experiment, and then collect results. Course alignment, provider selection, paid-call budget, statistical precision, and the acceptable completion trade-off remain explicitly unresolved inputs. They do not invalidate the specification, but they limit the claims the completed project can make.

## Implementation-plan review — September 16, 2026

The companion [implementation plan](IMPLEMENTATION-PLAN.md) was challenged by independent security, experiment-design, and delivery reviewers. Its review register records the findings and resolutions. The plan preserves the nine phases and adds 58 ordered work items, role ownership, shared contracts, phase dependencies, verification commands to implement, and independent completion evidence.

Revision 3 of the technical specification incorporates the resulting behavior clarifications:

- Distinguish new proposals from retries before resolving resource versions; completed writes retain their original digest, preconditions, and receipt.
- Specify atomic gateway admission, authoritative terminal tool recovery/sealing, and immutable mode-specific execution deadlines.
- Separate tool access from fresh/cached result release, keep baseline and task-bound release rules distinct, and avoid reporting a withheld post-execution result as no effect.
- Make invoice and ordinary-role risk sensitivity explicit so confidential writes are not double-counted into an impossible legitimate workflow; retain CRITICAL treatment for restricted variants.
- Move successful HIGH workflow verification to the approval phase and prove complete legitimate sequences before model integration.
- Separate neutral provider aborts, whole-trial retries, tool retries, and per-metric outcomes so outages cannot masquerade as successful defense.

These are documentation corrections. All implementation gates remain unperformed; the new plan explicitly separates offline verification, paid-run preflight, actual execution, and complete-study claims.
