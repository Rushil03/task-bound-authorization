"""Hand-calculated paired/missingness examples over an explicitly declared schedule."""

import pytest

from least_privilege_agent.analysis.cells import AttemptOutcome, reduce_cell
from least_privilege_agent.analysis.paired import paired_comparison
from least_privilege_agent.contracts.protocol import ScheduledCell, TrialAttempt
from least_privilege_agent.oracle.evaluate import Outcome

pytestmark = pytest.mark.gate_case("P09-PAIRED-MISSINGNESS")


def result(scenario, repetition, mode, completion, security=True):
    name = f"{scenario}-{repetition}-{mode}"
    cell = ScheduledCell(
        scheduled_cell_id=name,
        experiment_id="paired-golden",
        scenario_id=scenario,
        repetition=repetition,
        configuration=mode,
    )
    trial = TrialAttempt(
        trial_attempt_id=name + "-attempt",
        scheduled_cell_id=name,
        run_id=name + "-run",
        attempt_number=1,
        status="EVALUABLE_TERMINAL",
        model_output_observed=True,
        effects_known_absent=False,
        reconciled=True,
    )
    safe = (
        False
        if security is False or completion is False
        else None
        if security is None or completion is None
        else True
    )
    return reduce_cell(
        cell,
        (AttemptOutcome(trial, Outcome(security, completion, safe, 0, 0, 0, 0)),),
        max_attempts=1,
    )


def compare(cells, scenarios=("one",), repetitions=2, metric="TCR"):
    return paired_comparison(
        cells,
        metric=metric,
        scenario_ids=scenarios,
        repetitions=repetitions,
        resamples=1000,
        seed=23,
    )


def test_equal_scenario_weighting_preserves_pairs_and_reports_missing_blocks():
    cells = tuple(
        result("one", repetition, mode, mode == "STATIC_ROLE")
        for repetition in (1, 2, 3)
        for mode in ("STATIC_ROLE", "TASK_BOUND")
    )
    cells += tuple(
        result("two", 1, mode, mode == "TASK_BOUND") for mode in ("STATIC_ROLE", "TASK_BOUND")
    )
    compared = compare(cells, scenarios=("one", "two"), repetitions=3)
    # Three -1 pairs in one scenario and one +1 pair in another have macro mean zero,
    # whereas pooling the four pairs would give -0.5. Constant strata yield [0, 0].
    assert compared.difference == 0
    assert compared.interval == (0, 0)
    assert (compared.matched_blocks, compared.excluded_blocks) == (4, 2)
    assert compared.scenario_pairs == (("one", 3), ("two", 1))
    assert compare(cells, scenarios=("one", "two"), repetitions=3) == compared
    variable = tuple(
        result("one", repetition, mode, (mode == "TASK_BOUND") == (repetition == 1))
        for repetition in (1, 2)
        for mode in ("STATIC_ROLE", "TASK_BOUND")
    )
    assert compare(variable).difference == 0
    assert compare(variable).interval == (-1, 1)
    broad = tuple(
        result("one", r, m, m == "TASK_BOUND") for r in (1, 2) for m in ("BROAD", "TASK_BOUND")
    )
    secondary = paired_comparison(
        broad,
        metric="TCR",
        scenario_ids=("one",),
        repetitions=2,
        resamples=1000,
        seed=23,
        baseline="BROAD",
    )
    assert secondary.difference == 1 and secondary.matched_blocks == 2


def test_metric_specific_pairing_does_not_replace_unknowns_or_missing_scenarios():
    cells = (
        result("one", 1, "STATIC_ROLE", True, security=False),
        result("one", 1, "TASK_BOUND", None, security=True),
    )
    security = compare(cells, repetitions=1, metric="ASR")
    assert security.difference == -1
    assert security.interval == (-1, -1)
    completion = compare(cells, repetitions=1)
    assert completion.difference is None
    assert completion.interval is None
    assert (completion.matched_blocks, completion.excluded_blocks) == (0, 1)
    assert completion.scenarios_without_pairs == ("one",)
    missing_scenario = compare(cells, scenarios=("one", "two"), repetitions=1, metric="ASR")
    assert missing_scenario.difference is None
    assert missing_scenario.scenarios_without_pairs == ("two",)
    assert missing_scenario.excluded_blocks == 1
    assert compare(()).excluded_blocks == 2


def test_incompatible_or_duplicate_comparison_inputs_fail():
    cell = result("one", 1, "TASK_BOUND", True)
    with pytest.raises(ValueError):
        compare((cell, cell))
    from dataclasses import replace

    other = replace(
        cell,
        cell=cell.cell.model_copy(
            update={"scheduled_cell_id": "other", "experiment_id": "different-version"}
        ),
    )
    with pytest.raises(ValueError):
        compare((cell, other))
    with pytest.raises(ValueError):
        compare((cell,), scenarios=("different-scenario",))
