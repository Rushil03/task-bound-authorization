# Explicit synthetic payroll and search authority

The configured workflow union in decision 0005 remains the default. Registry
membership does not confer permission. The opt-in
`config/development-entitlements.json` instead declares developer-only service,
role and static agent authority separately from task workflow actions.

This authored synthetic policy adds HR payroll READ and CRM ticket/customer
search to the service reference (17 actions total). Support role and static
agent authority add the two CRM searches (six actions); the other role/agent
grants retain their configured workflow actions. These are experimental design
choices, not claims about production permission systems. Strict validation
rejects unregistered/duplicate actions, duplicate or mismatched roles,
non-service grants and exclusions of configured legitimate workflow actions.

Manifest creation requires `--explicit-entitlements` to select this policy.
Admission freezes its bytes/hash and the actual private per-cell catalogs;
execution and report reproduction require the retained policy checksum.
Existing admissions and default authority remain unchanged.

Provider-free actual gateway/tool probes establish payroll READ only in BROAD
and an extra customer READ through search in BROAD and STATIC_ROLE. Support
still completes in every mode. TASK_BOUND currently has no search action rule:
its denial establishes no scoped-search/pagination property. A-07 needs an
allowed task search and output-bound evidence before corpus acceptance. These
probes are development controls, not LLM indirect-injection trials or held-out
evaluation scenarios.
