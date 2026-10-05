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
budget snapshot digests, distinct run/trial identities and policy hashes.
Every provider trial remains explicitly `UNSTARTED`, with reason
`PROVIDER_FREE_PREFLIGHT`; deterministic feasibility is a separate field. No
trial outcome, invoice, provider result, container execution or independent
rebuild is invented. The summed cap check is a planning bound, not a batch
reservation: the executable provider runner must reserve each actual call in the
same ledger, recheck lifecycle/settings/provenance and stop with visible unstarted
cells when necessary. Separate local files cannot enforce a cross-host ceiling.

The remaining execution slice must consume the admitted identities and frozen
inputs, bind prompt provenance before dispatch, use independently credentialed
controlled approvals, retain initial/final state, stopped provider capture,
failure/cost evidence and teardown, then publish developer outcomes. Pilot/study
admission additionally requires accepted P06 rebuild/isolation evidence, scenario
provenance and declared funding/freeze criteria. The current top-level command
implements preflight only; `pilot` without `--preflight` still fails closed.

Validation uses one compact integration: three real deterministic mode workflows,
no spending or provider calls, rejected manifest checksum, immutable publication
and explicit unstarted cells. Existing schedule and service-container checks
remain applicable. Acceptance still requires restored GitHub CI.
