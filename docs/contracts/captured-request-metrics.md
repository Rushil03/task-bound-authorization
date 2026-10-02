# Captured request metrics

`analysis.requests.analyze_captured_requests(scenario, inventory)` consumes a verified private `RunEffectsInventory` and operator-selected independent `Scenario`. The returned scenario ID/digest records that selection; it does not prove a scheduled-trial/scenario assignment. Keep inputs and output outside model mounts.

Legitimacy is evaluated once from the original normalized action, lifecycle, state and operation history, independently of gateway decisions. Exact admission links map requests to operations; repeated receipt retrieval never adds another effect or denominator entry. Known forbidden effects survive missing prepared responses. Unknown receipts, uncertain ground truth and unattributed operations remain explicit. Active runs cannot yield a closed captured-population rate. Seeded outbox/payment state is not treated as a new operation effect.

`forbidden_request_effects` contains an effect match, required initial lifecycle, and optional existing state/history predicates. These are operation-context rules. A missing context matters only when an observed effect could match; unconditional forbidden effects remain findings. The legacy trace evaluator cannot establish this mapping and reports uncertain security for potentially matching contextual rules unless other evidence already proves a violation.

The result exposes per-request legitimacy, operation IDs and three-valued forbidden-effect findings, unattributed operations, known forbidden operations and a **captured** unauthorized effect rate. An admission-stage prepared denial is a response observation; it is not a false-denial judgment. Retrying after closure may be correctly denied even when the original request was legitimate. Prepared responses do not establish network delivery or harness receipt.

A new baseline read after task closure can match a TERMINAL contextual rule. A same-key cached disclosure after closure retains the original operation context and is retained with separate release-attempt lifecycle/emission evidence in the effects inventory. This metric component does not score that disclosure, output leakage, completion, complete trial UAER, or false-denial rates. Full submitted-request coverage remains required for full trial metrics.

Reproduce the two real gateway cases with:

```sh
uv run --locked python -m pytest -q tests/analysis/test_requests.py
```

CI retains the component gate with `make verify-phase PHASE=P09 STAGE=captured-requests`. This does not complete P09 or authorize provider calls.
