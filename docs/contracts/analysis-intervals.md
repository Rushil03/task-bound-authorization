# Descriptive binomial intervals

`analysis.intervals.BinomialRate` takes explicit integer success/trial counts and a confidence level (the plan's default is 0.95). It returns the measured proportion and a two-sided Wilson score interval. With zero trials, both are `None` (N/A); an empty sample is never evidence of zero risk. Negative, inconsistent, fractional, or boolean counts and invalid confidence levels are rejected.

The Wilson implementation follows the [NIST published score-interval formula](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm). The compact golden check uses NIST's 26/200 example: its one-sided 95% lower limit shares the z value of a two-sided 90% interval. It also checks zero, half, and all successes at n=10.

For zero observed successes only, `zero_success_upper` reports the exact one-sided binomial upper bound `1 - (1 - confidence)^(1/n)`. At confidence 0.95 and n=10, this is about 0.2589. It is distinct from the two-sided Wilson upper endpoint, about 0.2775. Both depend on the declared binomial assumptions; neither treats repeated variants as independent attack families or proves safety across an untested population.

Reproduce the two golden checks with:

```sh
uv run --locked python -m pytest tests/analysis/test_intervals.py -q
```

`make verify-phase PHASE=P09 STAGE=intervals` records this component after same-head P01 verification. The full `analysis-offline` stage still requires metric/retry accounting and paired-missingness calculations; `analyze` remains unimplemented and no measured study results are claimed.
