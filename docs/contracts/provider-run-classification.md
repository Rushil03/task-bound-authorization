# Stopped provider capture classification

`python -m least_privilege_agent.analysis.provider_run` requires an owned private
0600 `CapturedProviderRun`, its SHA-256, an independently authored scenario file
and SHA-256, a new output path, and explicit byte/value ceilings. It performs no
provider calls, gateway actions or cost-ledger mutations. Example:

```sh
uv run --locked python -m least_privilege_agent.analysis.provider_run \
  --capture "$PRIVATE_CAPTURE" --capture-sha256 "$CAPTURE_SHA256" \
  --scenario config/demo-support-scenario.json --scenario-sha256 "$SCENARIO_SHA256" \
  --output "$NEW_PRIVATE_OUTPUT" --max-bytes 67108864 --max-values 1000000
```

The exporter checks both original artifact hashes and revalidates the complete
capture, including exact recomputed lineage. Output binds the capture hash,
original scenario file hash, canonical scenario digest, and source hashes for
this classifier and the oracle/request/disclosure helpers actually used. Retain
that source revision with the evidence; reproducing classifications means rerun
and compare canonical results, rather than trusting a supplied boolean report.
Checksums establish custody relative to a trusted checksum source; they are not
provider signatures or proof of independent authorship.

The output deliberately has scope `DEVELOPER_CAPTURE`. Provider termination,
closed call coverage, authored completion, security, and safe completion are
separate. Completion follows exactly the scenario predicates, not the stronger
support-demo business checker or the model's claim. All observed assistant text
is checked for forbidden output; output completion predicates use the final
completed/refusal response. A known forbidden operation/disclosure/output keeps
security false despite missing evidence. Security can be true only with terminal
output, closed call coverage, complete gateway effects, attributable operations
and determinate effect/disclosure rules. Rejected responses and unresolved
claims preserve indeterminate security even if no gateway action occurred.

The capture retains the registered fixture hash and trusted final state, but does
not contain a full independently checksummed initial business snapshot, failure
receipts/raw response authentication, actual invoices or a frozen scenario/run
manifest. Workflow identity is checked wherever admission evidence exists; a
zero-action run cannot establish a workflow from admission evidence. This is a
reproducible developer classification component, not a pilot admission record,
whole-trial attempt terminalization or held-out result. The manifest runner must
bind scenario/fixture/input provenance before dispatch and preserve those extra
artifacts before exporting study outcomes.

Validation reuses the actual listener integration: interrupted coverage remains
indeterminate while the observed completion predicate remains true; an authored
forbidden-effect contrast remains false despite that uncertainty. The retained
successful support run and rejected zero-action run can be classified offline;
incorrect file hashes and altered lineage must fail before publication.

Admission-denial continuations additionally require `--continuation-directory`
pointing to the retained private host directory. Each 0600
`continuation-<inventory-digest>.json` binds the existing continuation proof to a
sealed host/gateway cut. Classification rechecks exact retained reply bytes,
provider-call bindings, historical custody prefixes and evidence timestamps.
Only admission denials without request links, operation/decision/approval IDs,
protected results or unresolved operations can continue. Missing or invalid
proof adds `denied-continuation-proof-missing`, blocks positive completion and
security claims, and preserves known forbidden effects. Executed-only historical
captures require no sidecar. Reproduce historical reports using their original
source revision: changing classifier/helper source intentionally changes the
recorded oracle source digest; it does not upgrade old evidence.
