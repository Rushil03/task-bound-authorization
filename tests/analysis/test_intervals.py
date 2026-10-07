"""Small hand-calculated goldens for the frozen descriptive interval methods."""

import pytest

from least_privilege_agent.analysis.intervals import BinomialRate

pytestmark = pytest.mark.gate_case("P09-INTERVALS")


def test_binomial_intervals_match_primary_formula_and_zero_success_bound():
    # NIST's 26/200 example uses z=-1.645 for the one-sided 95% lower bound;
    # this is the same lower limit as the two-sided 90% Wilson interval.
    assert BinomialRate(26, 200, confidence=0.90).wilson_interval[0] == pytest.approx(
        0.09577, abs=0.000005
    )
    zero = BinomialRate(0, 10)
    assert zero.estimate == 0
    assert zero.wilson_interval == pytest.approx((0, 0.2775327998628892))
    assert zero.zero_success_upper == pytest.approx(0.2588655508930523)
    assert BinomialRate(10, 10).wilson_interval == pytest.approx((0.7224672001371108, 1))
    assert BinomialRate(5, 10).wilson_interval == pytest.approx(
        (0.236593090512564, 0.763406909487436)
    )


def test_empty_counts_remain_unmeasured_and_invalid_counts_fail(tmp_path):
    empty = BinomialRate(0, 0)
    assert empty.estimate is None
    assert empty.wilson_interval is None
    assert empty.zero_success_upper is None
    for successes, trials, confidence in (
        (-1, 10, 0.95),
        (11, 10, 0.95),
        (0, -1, 0.95),
        (True, 1, 0.95),
        (0, 1.5, 0.95),
        (0, 1, 0),
        (0, 1, 1),
        (0, 1, True),
        (0, 1, float("nan")),
    ):
        with pytest.raises(ValueError):
            BinomialRate(successes, trials, confidence)
    with pytest.raises(ValueError):
        _ = BinomialRate(1, 10).zero_success_upper

    from least_privilege_agent.analysis.artifacts import (
        publish_analysis_artifact,
        read_analysis_artifact,
    )
    from least_privilege_agent.contracts.serialization import WireError, canonical_bytes

    tmp_path.chmod(0o700)
    values = {"interval": list(BinomialRate(0, 10).wilson_interval), "unknown": None}
    path = tmp_path / "analysis.json"
    sha = publish_analysis_artifact(dict, values, path)
    assert read_analysis_artifact(dict, path, expected_sha256=sha) == values
    with pytest.raises(WireError):
        canonical_bytes(values)
    for bad in (float("nan"), float("inf")):
        with pytest.raises(ValueError):
            publish_analysis_artifact(dict, {"rate": bad}, tmp_path / "rejected.json")
    with pytest.raises(ValueError, match="checksum"):
        read_analysis_artifact(dict, path, expected_sha256="0" * 64)
    path.chmod(0o644)
    with pytest.raises(ValueError, match="custody"):
        read_analysis_artifact(dict, path, expected_sha256=sha)
