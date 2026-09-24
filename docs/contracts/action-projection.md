# Task-bound action projection

`project_task_action` is a P04 policy component for one typed business action.
It reparses the persisted compiled task and current P02 metadata, rechecks the
frozen scope, then requires the action key and target to match an authored
workflow binding. It returns exact selected read/write fields and the trusted
record/field classifications touched by that action. A field's classification
is read only when that field is selected; unrelated RESTRICTED fields do not
raise the risk of a narrow read. Every touched record's own classification is
still a floor.

Read actions use the P02 tool's actual default fields when callers omit an
explicit field list; a default that exceeds the task projection is denied.
Writes select the fields actually changed by supported authored actions, plus
their required integrity reads. Messages require the frozen recipient and
reject CC, BCC and attachments because the current authored workflows bind
none. The IT ticket write may only set `closed`, including when a ticket is
already closed; it cannot reopen the request. Role grants require the frozen
ordinary role, source request and a currently open request; invoice approval
requires a reviewed invoice. Unknown
or unbound actions fail closed.

This component does not authenticate an agent, reserve a budget, issue an
approval, admit or dispatch an operation, or authorize result release. The
gateway must recompute it under synchronized current control/business-state
admission and independently enforce state, budget, risk, retry and release
rules. In particular, a classified projection alone is never an ALLOW.
