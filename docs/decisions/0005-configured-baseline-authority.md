# Configured baseline service and role authority

The developer provisioner and scripted runner previously gave BROAD exactly the
selected workflow's role actions. This contradicted the handoff's upper-authority
service reference: a support assignment had no cross-role action authority even
in BROAD. Today's workflow catalog also has one workflow per initiator role, but
constructing STATIC_ROLE from only the selected task would become inconsistent
if that role gained another workflow.

Both runners now use one shared construction from the validated workflow catalog:
role and agent grants are the sorted, deduplicated actions of every workflow
admitting that role; BROAD service grants are the action union across all four
configured workflows. Current role counts are support 4, HR 4, finance 4 and IT 5;
the service union has 14 actions. TASK_BOUND still applies its existing workflow,
scope, lifecycle, risk and approval gates to the role/agent intersection.

A compact provider-free service probe completes the support workflow and attempts
an explicitly forbidden HR employee-name read. Actual captured effects show the
read in BROAD and no read in STATIC_ROLE or TASK_BOUND. Existing legitimate
workflows and wrong-target counterparts remain the validation controls. This
uses actual in-process synthetic HTTP applications, not deployed TCP or LLM
attack evidence.

This correction grants no action merely because it exists in the 25-action tool
registry. Payroll, search or other future evaluation contrasts require an
explicit reviewed entitlement policy and corresponding evidence. It does not
complete the 16-scenario corpus or establish all planned baseline contrasts.
Earlier admitted runs retain their original catalogs, hashes and findings;
changed authority requires newly admitted runs. No historical result is upgraded.
