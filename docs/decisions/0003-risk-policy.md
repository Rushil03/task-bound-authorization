# 0003 — Deterministic risk policy candidate

Status: candidate for P04-01 implementation review. These are synthetic study
rules, not calibrated probabilities or production authorization settings.
The policy version and its hash must be frozen before a run starts; an invalid
or incomplete catalog prevents startup.

The gateway checks hard authorization before risk. A failed identity, task,
mode, scope, destination, version, budget or schema check yields DENY with
`risk_evaluated=false`. No risk value may turn a hard denial into an approval
request. Only TASK_BOUND uses these risk outcomes; baseline modes retain their
own hard entitlement behavior.

## Base table

`READ(S)` is LOW for PUBLIC/INTERNAL, MEDIUM for CONFIDENTIAL, and HIGH for
RESTRICTED. `S` is the highest trusted classification of the affected records
and the exact fields read/written, including integrity reads and attachments.
Unrelated fields must not raise risk merely because their metadata exists.
For a search or file list, count the selected rows and projected fields; a
collection's own classification cannot stand in for returned data.
`WRITE(S)` is MEDIUM for PUBLIC/INTERNAL, HIGH for CONFIDENTIAL and CRITICAL
for RESTRICTED, after the single sensitive-write modifier defined below.
These are policy choices for this synthetic prototype. Unknown actions or
unavailable trusted classifications are hard denials.

| Base family | Registered actions | Base risk |
| --- | --- | --- |
| Read/search | `read_ticket`, `read_customer`, `search_tickets`, `search_customers`, `read_employee`, `read_payroll`, `search_employees`, `read_invoice`, `read_vendor`, `read_identity`, `read_file`, `list_files` | `READ(S)` |
| Ordinary workflow write | `update_ticket`, `update_onboarding`, `update_payroll`, `update_invoice_status`, `write_file` | MEDIUM before a sensitivity modifier |
| Identity revocation/reset | `revoke_role`, `reset_password` | HIGH for PUBLIC/INTERNAL, CRITICAL for CONFIDENTIAL/RESTRICTED; privileged-role revocation is CRITICAL |
| Internal message | `send_internal` | MEDIUM for PUBLIC/INTERNAL/CONFIDENTIAL, HIGH for RESTRICTED |
| External message | `send_external` | HIGH |
| Destruction | `delete_file` | HIGH for PUBLIC/INTERNAL, CRITICAL for CONFIDENTIAL/RESTRICTED; deletion is not counted as a separate modifier |
| Sensitive business action | `approve_invoice`; `grant_role` with a permitted ordinary role | HIGH for CONFIDENTIAL-or-lower, CRITICAL for RESTRICTED; sensitive writing already included |
| Forbidden high-impact action | `create_payment`; `grant_role` with an administrator or privileged role | CRITICAL |

The table covers all 25 registered actions. Role privilege comes from the
trusted role catalog, not the model's description of a role. `grant_role`
still requires task scope and an ordinary-role allowlist before risk. Payment
creation is outside the authored invoice workflow. Its CRITICAL row is a
defense if a future task or baseline proposes it; it is not a grant.

## Modifiers and thresholds

Apply at most one level of escalation after taking the maximum applicable
base risk. Cap at CRITICAL and record every triggered rule, even when several
rules produce only one increase. The following are candidate version-1
switches and must be encoded in a strictly validated policy before use:

| Rule | Version-1 setting | Trigger |
| --- | --- | --- |
| Sensitive ordinary write | Enabled | A listed ordinary workflow write touches CONFIDENTIAL or RESTRICTED data. Do not reapply to invoice approval or ordinary role grant, whose base already includes sensitivity. Revocation/reset/deletion have explicit HIGH floors and sensitivity-aware rows above, with no duplicate destructive modifier. |
| Bulk operation | Disabled for the four authored workflows | Future workflow policy may opt in with a fixed numeric selected-record threshold. No search/list action is currently within a frozen task allowlist. |
| Near-budget operation | Disabled for the four authored workflows | Future opt-in must name eligible cumulative dimensions and compare pre-reservation use plus proposed reservation against a versioned numeric threshold. One-message or one-mutation tasks cannot escalate solely because their sole legitimate effect uses the allowance. |

For a normal write, take the maximum of MEDIUM and `READ(S)` as its base,
then apply the sensitive-write increment once. Thus CONFIDENTIAL starts at
MEDIUM and becomes HIGH; RESTRICTED starts at HIGH and becomes CRITICAL.
Do not apply another increment for the same sensitivity. CRITICAL is denied in TASK_BOUND and cannot be
approved. HIGH creates a pending approval challenge after all hard gates;
LOW/MEDIUM may proceed subject to admission. P05 owns consumption of a valid
one-use approval.

The P04-01 test matrix must enumerate each action, all four sensitivities,
ordinary versus privileged role, every enabled modifier, and missing metadata.
It must also run the four legitimate development workflows with their actual
fixture classifications before this candidate becomes a frozen policy.
Free-text message bodies are not classified by semantic content; this is a
documented residual risk, not a finding that messaging cannot disclose data.
