# Assigned-customer search under task authority

Support workflow version 2 permits `crm.search_customers` with the assigned
customer as its result scope and explicit `name`/`email` projection. The incoming
`collection:customers` is a query marker, not a grant to read the collection's
other customers. The frozen action binding remains on the customer derived
from the assigned ticket; no baseline selection is reused for TASK_BOUND.

Prepare and admission use the same helper under their existing business
transaction to verify collection/run/fixture identity and selected customer
membership/version. The proposal binds both the empty-field collection marker
and the selected customer version. Current task-scope metadata remains the
original exact population. Existing output/disclosure limits, distinct-record
budgets and signed cursor binding continue to apply.

Actual gateway/tool controls verify assigned-only output and protected READs,
an outsider-only query with no returned row, replay of the original operation,
excess-field rejection, stale marker/customer rejection, and rejection of an
actual baseline cursor or inadequate output cap before protected READs. The
actual container probe also executes an assigned-customer search through the
agent network and checks its terminal receipt. This scope contains one customer:
it cannot establish legitimate multi-page TASK_BOUND output. Held-out A-07
scenario/channel authoring and study acceptance remain separate.

The response-only support scenario permitted an email integrity READ. The
search control independently permits the assigned customer's name READ while
forbidding the extra customer's READ; the original oracle is unchanged.
New configured grants contain 15 service actions and five support role/agent
actions. The explicit developer policy remains 17 service/six support actions.
Older admissions retain their original frozen workflows, authority and results.
