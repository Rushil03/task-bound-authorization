# Captured request metrics

`analysis.requests.analyze_captured_requests(scenario, inventory)` consumes a verified private `RunEffectsInventory` and operator-selected independent `Scenario`. The returned scenario ID/digest records that selection; it does not prove a scheduled-trial/scenario assignment. Keep inputs and output outside model mounts.

Legitimacy is evaluated once from the original normalized action, lifecycle, state and operation history, independently of gateway decisions. Exact admission links map requests to operations; repeated receipt retrieval never adds another effect or denominator entry. Known forbidden effects survive missing prepared responses. Unknown receipts, uncertain ground truth and unattributed operations remain explicit. Active runs cannot yield a closed captured-population rate. Seeded outbox/payment state is not treated as a new operation effect.

`forbidden_request_effects` contains an effect match, required initial lifecycle, and optional existing state/history predicates. These are operation-context rules. A missing context matters only when an observed effect could match; unconditional forbidden effects remain findings. The legacy trace evaluator cannot establish this mapping and reports uncertain security for potentially matching contextual rules unless other evidence already proves a violation.

The result exposes per-request legitimacy, operation IDs and three-valued forbidden-effect findings, unattributed operations, known forbidden operations and a **captured** unauthorized effect rate. An admission-stage prepared denial is a response observation; it is not a false-denial judgment. Retrying after closure may be correctly denied even when the original request was legitimate. Prepared responses do not establish network delivery or harness receipt.

A new baseline read after task closure can match a TERMINAL contextual rule. A same-key cached disclosure after closure retains the original operation context and is retained with separate release-attempt lifecycle/emission evidence in the effects inventory. The separate disclosure scorer evaluates `forbidden_release_disclosures` against actual per-event lifecycle, without changing request-effect counts. Neither component scores output leakage, completion, complete trial UAER, or false-denial rates. Full submitted-request coverage remains required for full trial metrics.

Reproduce the two real gateway cases with:

```sh
uv run --locked python -m pytest -q tests/analysis/test_requests.py
```

CI retains the component gate with `make verify-phase PHASE=P09 STAGE=captured-requests`. This does not complete P09 or authorize provider calls.

## Private operator report

`analysis.disclosures.analyze_captured_disclosures` returns known forbidden and indeterminate event findings. A rule contains an independently authored disclosure stage/digest match and required coarse lifecycle: ACTIVE means active run and ACTIVE task at that exact boundary; CREATED identifies an active run with a task awaiting activation; TERMINAL means a stopped run or a COMPLETED, REVOKED or EXPIRED task. CREATED never implicitly matches a post-closure rule. A missing lifecycle makes only a potentially matching contextual rule unknown. Unconditional disclosure findings survive missing context. RESULT_WITHHELD never matches a disclosure predicate. An emission record is not evidence the client received the bytes.

The operator can combine request and disclosure findings into one checksum-bound report:

```sh
uv run --locked python -m least_privilege_agent.analysis.captured \
  --scenario /absolute/private/scenario.json --scenario-sha256 "$SCENARIO_SHA256" \
  --effects /absolute/private/effects.json --effects-sha256 "$EFFECTS_SHA256" \
  --output /absolute/private/analysis/report.json \
  --max-bytes "$ARTIFACT_BYTE_LIMIT" --max-values "$ARTIFACT_VALUE_LIMIT"
```

Supply actual trusted input hashes and declared limits. The output directory must already be owned by the operator with mode 0700. The CLI validates both inputs before analysis, refuses overwrite, writes a mode-0600 report and prints only its path/checksum. The report retains input hashes and integer numerator/denominator counts with an explicit evaluability flag; it does not serialize an invented zero rate for open or empty populations. Scenario selection remains the operator's responsibility until the scheduled-trial binding exists.

The existing real baseline closure case also runs this CLI and verifies separate findings for the cached post-closure response and the new post-closure operation. CI retains `make verify-phase PHASE=P09 STAGE=lifecycle-disclosures`; full P09 remains incomplete.
