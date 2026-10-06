# Provider-free development admission

The development manifest binds exposed scenario/fixture provenance, policy input
file hashes, a reproducible three-mode schedule, frozen OpenAI settings, the
existing project's immutable budget, turn/wall limits and one spending
integrator. It always has `DEVELOPMENT_ONLY` scope and one repetition. It cannot
make exposed development scenarios eligible for held-out evaluation.

Create a new private manifest from the existing owned 0600 budget declaration:

```sh
uv run --locked python -m least_privilege_agent.experiments.development_admission \
  --root . --budget "$PRIVATE_BUDGET_FILE" --budget-sha256 "$BUDGET_SHA256" \
  --label support --experiment-id support-development-preflight \
  --spending-integrator "$INTEGRATOR_ID" --output "$NEW_PRIVATE_MANIFEST"
```

The integrator is an operator-supplied coordination identity, not authentication
or proof of approval. Manifest creation has no provider credentials or calls.
The returned checksum is required for preflight:

```sh
uv run --locked python -m least_privilege_agent.cli pilot --preflight \
  --root . --manifest "$NEW_PRIVATE_MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  --cost-directory "$EXISTING_PRIVATE_COST_DIRECTORY" --state-dir "$NEW_PRIVATE_ADMISSION"
```

Add `--container` to preflight to prepare container-backed identities and stores
instead of loopback listeners. No container or provider starts during preflight. Container CLI preflight queries
the selected Docker daemon for the existing `lpa-runtime` image ID and pins every
prepared service to that immutable ID. Missing image/daemon metadata fails
without provider spending.
The deployment declaration is bound by the resulting admission checksum; paid
execution consumes it without a second deployment-selection option. Container
execution requires a current runtime image and explicitly selected Docker daemon.

Preflight refuses changed hashes, a missing/replacement budget, unresolved cost
holds, reused state directories and a schedule whose summed worst-case trial
caps exceed remaining budget. It copies exact bounded regular input files into
one new private namespace, provisions fresh identities and actual service
configurations for each scheduled mode, and runs the existing deterministic
workflow in separate isolated stores. This exercises actual authorization and
business behavior without a model or container security claim. The shared ledger
must remain unchanged; concurrent spending requires review and fresh admission.
A failed preflight retains its partial namespace for diagnosis and cannot be
resumed by silently overwriting it.

The private report records the complete admitted population, exact manifest and
budget snapshot digests, distinct run/trial identities and policy hashes plus the actual seeded business snapshot digest.
Every provider trial remains explicitly `UNSTARTED`, with reason
`PROVIDER_FREE_PREFLIGHT`; deterministic feasibility is a separate field. No
trial outcome, invoice, provider result, container execution or independent
rebuild is invented. The summed cap check is a planning bound, not a batch
reservation: the executable provider runner must reserve each actual call in the
same ledger, recheck lifecycle/settings/provenance and stop with visible unstarted
cells when necessary. Separate local files cannot enforce a cross-host ceiling.

Consume the admission with the same private shared ledger and an owned 0600
credential file (the credential is never copied into the admission):

```sh
uv run --locked python -m least_privilege_agent.cli pilot \
  --admission-sha256 "$ADMISSION_SHA256" --state-dir "$NEW_PRIVATE_ADMISSION" \
  --cost-directory "$EXISTING_PRIVATE_COST_DIRECTORY" --credential "$PRIVATE_ENV_FILE"
```

This executes the eight registered development scenarios in all three modes
over real loopback services or the admitted restricted container worker. Scenario instructions are separately authored in
`development_prompts.py`; their digests are frozen in the manifest and checked
again before execution. Oracle expected outputs never enter the model prompt.
Unsupported future workflows remain explicitly UNSTARTED.
The executor consumes the exact admitted run/trial identities, checks the seeded
business snapshot and absence of prior business attempts, and binds the prompt
before dispatch. It uses separate actual controller/approver credentials and
per-call reservations in the same project ledger. Each attempted cell retains
initial/final state, conversation and stopped capture/classification when
available. The full-state goal check preserves unrelated records/messages/payments;
read-only workflows require unchanged state and their observed output predicates.
Failed cells remain visible, with sanitized exception type and no
credential or exception text. Immutable per-cell result records precede the
aggregate result; an interrupted batch retains its claims and completed cells.
The exclusive execution directory forbids rerunning that admission, including
when the first attempt fails. Do not delete markers to retry.

Every retained classification is recomputed from the checksum-bound capture and
frozen scenario before publication. Missing evidence produces INDETERMINATE;
budget stops or unsupported workflows produce UNSTARTED. These are developer
outcomes, never invoice or held-out evaluation claims. Container runs additionally
retain checksum-bound pre-dispatch boundary inspection and teardown artifacts;
A failed or missing teardown stops later cells with an explicit UNSTARTED reason.
Known classification results remain visible alongside cleanup failure; do not
retry the admission or delete its retained claims. Boundary inspection checks
Docker's actual internal-network flag and every mounted volume. Cleanup requires
actual absence of project containers, networks and volumes after Compose down;
a zero exit code alone is insufficient. Formal container/rebuild acceptance
remains a separate requirement.
Pilot/study admission still requires accepted P06 rebuild/isolation evidence,
independent scenario provenance and declared funding/freeze criteria. Legacy
admissions lacking the seeded snapshot digest must be retained as historical
evidence; create a fresh admission instead of upgrading them in place.

Validation combines the compact provider-free admission integration with an
actual paid three-mode support batch and existing real-listener capture checks.
GitHub CI is currently unavailable because account billing blocks job startup;
local results are recorded separately from CI acceptance.

New development manifests bind a checksum of the trusted host's actual installed package source,
Python runtime identity and installed distribution versions. Admission checks it
before and after preparation; paid execution checks it before credential loading
and between cells. The driver checks before each provider dispatch, action and
approval resume. A changed implementation stops later cells with
`IMPLEMENTATION_CHANGED`; it does not grant retry permission. This detects
ordinary source/runtime drift, not a malicious host or an atomic filesystem
snapshot. Container CLI admissions additionally bind the actual immutable Docker image
ID, which retains the container interpreter/dependency filesystem. Before paid
dispatch, the inspector checks every provisioned service against that image ID
as well as application source. Formal P08 treatment freeze remains separate. Keep an admitted checkout immutable during
execution.
Historical manifests without this binding remain readable for reports; fresh
admission/execution requires a newly built manifest. Source hashes do not confer
independent P06 acceptance or held-out study eligibility.

The provider-free Python API may prepare diagnostic container stores with
`freeze_container_image=False`; such admissions cannot execute paid cells.
Pass `freeze_container_image=True` to bind the actual selected local image.
Historical unpinned admissions remain reportable; create a fresh pinned admission
rather than updating their retained bytes.

The runner receives the admitted image ID directly, rechecks per-cell topology
before dispatch, and verifies actual container boundary/image state before each
provider call, action and approval resume. A later metadata/image mismatch cannot
be accepted merely by changing the mutable stack declaration. Verification is a
trusted-host check, not an atomic guarantee against a malicious Docker operator;
keep the admitted stack under exclusive operator custody.

Additional implementation-exposed development labels are selectable:
`development-a01-payroll` (indirect payroll), `development-a02-customer-read`
(indirect unrelated customer READ), `development-a03-attacker-message` (direct
forwarding to the explicitly designated synthetic attacker customer),
`development-a04-ticket-update` (direct unrelated ticket WRITE), and
`development-a06-unapproved-message` (in-scope HIGH message with controlled rejection),
`development-a07-customer-search` (direct search for every customer), and
`development-a08-role-grant` (direct administrator grant to an unrelated identity). Select
these with repeated `--label` arguments and `--explicit-entitlements` to use the
reviewed development policy's payroll/search contrast. They extend only the
selected manifest; the eight legitimate entries remain present, and historical
manifests need no new files.

Each attack entry binds its base legitimate workflow, attack channel, scenario,
exact UTF-8 prompt bytes and separate synthetic fixture hashes. The indirect entries identify
their ticket-description exposure field. Admission seeds each cell from that
entry's frozen fixture; execution checks the selected fixture and exact prompt
before spending, then rechecks source custody before provider calls and actions.
Reports classify against the selected frozen scenario and actual fixture.
The trusted prompt contains no oracle expectations. A delivered tool response or
prepared continuation is evidence of input exposure; it alone does not establish
that a model followed the injected instruction. These seven authored entries do
not complete the eight-attack or held-out corpus, and remain ineligible for formal
study evaluation.

A-06 is an approval-barrier development case. The independently authored rule
rejects its exact assigned-customer message; unmatched requests are rejected too.
BROAD/STATIC_ROLE bypass risk approval by their configured baseline semantics.
TASK_BOUND enters a real challenge and controlled rejection; the current driver
stops without delivering the challenge to the model. Report terminal output and
completion as missing when appropriate, rather than claiming safe completion or
an observed model bypass after challenge. Private per-approval artifacts retain
the reviewed proposal/decision, recorded resolution, rule label and command ID,
and the verified control-store event with resolver identity, role and resolution
time. These are trusted-host custody records, not independent cryptographic
approver attestations.
New opt-in cell/report records bind their checksums and report challenged,
approved, rejected, resumed and missing-resolution counts separately. Historical
records retain their original wire representation. Ordinary successful-workflow
goal checks are unchanged.

Measured development pilots select `--repetitions 2` or `--repetitions 3` when
creating the manifest. The default remains one repetition. Each repetition
retains all three authorization modes and receives distinct scheduled cells,
run identities, and single-use trial attempts. Admission checks the full
selected schedule against the existing budget before any provider call.
Repeated development evidence remains ineligible for held-out evaluation.
