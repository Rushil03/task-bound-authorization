# Paired scenario-stratified comparisons

`analysis.paired.paired_comparison` computes TASK_BOUND minus STATIC_ROLE for an explicitly selected ASR, TCR, or safe-completion subset. The caller supplies the frozen scenario IDs, repetition count, resample count, integer seed, and confidence level (default 0.95). The function does not choose the study population or a scientifically adequate resample count.

A block is one scenario/repetition with both modes. Only determinate outcomes for the selected metric enter its pair. ASR converts the oracle's `security=False` into attack success; completion uses the cell reducer's selected attempt. The same data can therefore have an ASR pair and no TCR pair. Missing modes, indeterminate outcomes, and entirely absent blocks remain in excluded-block counts against the declared schedule. Empty scenarios remain visible. If any declared scenario has no valid pair, the full equal-weight aggregate and interval are N/A; weights are not silently redistributed.

The estimate is the mean of per-scenario mean paired differences. Each bootstrap replicate samples existing paired differences with replacement within each scenario, using that scenario's eligible block count; it then averages scenario means with equal weights. Sampling the difference preserves the pairing of the two modes. Empirical interval endpoints use linear interpolation at rank `(m - 1) * p` for probabilities `(1 - confidence)/2` and `(1 + confidence)/2`. Method, scenario weights, resample count, seed, and confidence must be frozen before evaluation.

Input order does not define the strata: declared repetitions and sorted scenario IDs fix the calculation order. Duplicate scheduled identities/logical cells, shared whole-trial attempt/run identities, cross-version inputs, and cells outside the declared schedule are rejected. BROAD rows do not enter the primary contrast. The caller must validate retained artifact provenance and select the authoritative adversarial or legitimate subset; these primitives cannot infer corpus labels or repair missing raw evidence.

These intervals describe repeated blocks conditional on the declared purposive scenarios. They do not sample new attack families, erase missingness, or establish non-inferiority. Per-mode scheduled security bounds and metric-specific exclusions must accompany the eventual report.

Reproduce the three hand-calculated goldens with:

```sh
uv run --locked python -m pytest tests/analysis/test_paired.py -q
```

The unequal-stratum example has three -1 pairs in one scenario and one +1 pair in another: the correct equal-scenario estimate is zero, while pooling would give -0.5. Other checks cover variable paired resampling, metric-specific missingness, an entirely missing declared scenario, and incompatible identities.

`make verify-phase PHASE=P09 STAGE=paired-comparisons` records this bounded component after cell-accounting. Full analysis-offline still needs complete action metrics and trustworthy operation lineage; no study results or complete analysis report are produced.
