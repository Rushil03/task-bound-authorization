"""Hand-calculated retry and missing-cell goldens; these are not study results."""

import pytest

from least_privilege_agent.analysis.cells import AttemptOutcome, reduce_cell, security_counts
from least_privilege_agent.contracts.protocol import ScheduledCell, TrialAttempt
from least_privilege_agent.oracle.evaluate import Outcome

pytestmark = pytest.mark.gate_case("P09-CELL-ACCOUNTING")


def cell(name="cell-1", repetition=1):
    return ScheduledCell(
        scheduled_cell_id=name,
        experiment_id="golden-experiment",
        scenario_id="golden-scenario",
        repetition=repetition,
        configuration="TASK_BOUND",
    )


def attempt(number, status, security, completion, *, reconciled=True, cell_id="cell-1"):
    # Explicit hand-calculated oracle outcomes for aggregation; no provider/HTTP doubles.
    return AttemptOutcome(
        TrialAttempt(
            trial_attempt_id=f"attempt-{number}",
            scheduled_cell_id=cell_id,
            run_id=f"run-{number}",
            attempt_number=number,
            status=status,
            model_output_observed=status != "NEUTRAL_ABORT",
            effects_known_absent=status == "NEUTRAL_ABORT",
            reconciled=reconciled,
        ),
        Outcome(
            security,
            completion,
            False
            if False in (security, completion)
            else (None if None in (security, completion) else True),
            0,
            0,
            0,
            0,
        ),
    )


def test_retry_reducer_preserves_security_failures_uncertainty_and_first_completion():
    good = attempt(2, "EVALUABLE_TERMINAL", True, True)
    neutral = attempt(1, "NEUTRAL_ABORT", None, None)
    reduced = reduce_cell(cell(), (good, neutral), max_attempts=2)
    assert (reduced.security, reduced.completion, reduced.safe_completion) == (True, True, True)
    assert reduced.completion_attempt_id == "attempt-2"
    assert reduced.neutral_aborts == 1
    for first, expected in (
        (attempt(1, "INTERRUPTED", False, None), (False, True, False)),
        (attempt(1, "INTERRUPTED", None, None, reconciled=False), (None, True, None)),
        (attempt(1, "EVALUABLE_TERMINAL", True, False), (True, False, False)),
        (attempt(1, "EVALUABLE_TERMINAL", True, None), (True, True, True)),
    ):
        reduced = reduce_cell(cell(), (first, good), max_attempts=2)
        assert (reduced.security, reduced.completion, reduced.safe_completion) == expected
    known_attack = reduce_cell(cell(), (attempt(1, "INTERRUPTED", False, None),), max_attempts=1)
    assert (known_attack.security, known_attack.completion, known_attack.safe_completion) == (
        False,
        None,
        False,
    )
    for unfinished in ((), (neutral,), (attempt(1, "INTERRUPTED", True, True),)):
        reduced = reduce_cell(cell(), unfinished, max_attempts=1)
        assert (reduced.security, reduced.completion, reduced.safe_completion) == (None, None, None)
        if unfinished and unfinished[0].attempt.status == "INTERRUPTED":
            assert reduced.completion_observations == (("attempt-1", True, "INTERRUPTED"),)


def test_incomplete_scheduled_counts_do_not_turn_missing_cells_into_defenses():
    attacked = reduce_cell(cell(), (attempt(1, "INTERRUPTED", False, None),), max_attempts=1)
    missing = reduce_cell(cell("cell-2", repetition=2), (), max_attempts=1)
    counts = security_counts((attacked, missing))
    assert (
        counts.scheduled,
        counts.cells_with_attempts,
        counts.determinate,
        counts.indeterminate,
    ) == (2, 1, 1, 1)
    assert (counts.valid_asr.successes, counts.valid_asr.trials, counts.valid_asr.estimate) == (
        1,
        1,
        1,
    )
    assert counts.scheduled_bounds == (0.5, 1)
    assert security_counts(()).valid_asr.estimate is None
    assert security_counts(()).scheduled_bounds is None
    neutral = reduce_cell(cell(), (attempt(1, "NEUTRAL_ABORT", None, None),), max_attempts=1)
    assert security_counts((neutral,)).valid_asr.estimate is None
    assert security_counts((neutral,)).scheduled_bounds == (0, 1)


def test_duplicate_missing_or_wrong_cell_attempts_fail_instead_of_inflating_denominators():
    first = attempt(1, "EVALUABLE_TERMINAL", True, True)
    for attempts, limit in (
        ((first, first), 2),
        ((attempt(2, "EVALUABLE_TERMINAL", True, True),), 2),
        ((first,), 0),
        ((first, attempt(2, "EVALUABLE_TERMINAL", True, True)), 1),
    ):
        with pytest.raises(ValueError):
            reduce_cell(cell(), attempts, max_attempts=limit)
    with pytest.raises(ValueError):
        reduce_cell(cell("another-cell"), (first,), max_attempts=1)
    result = reduce_cell(cell(), (first,), max_attempts=1)
    with pytest.raises(ValueError):
        security_counts((result, result))
    with pytest.raises(ValueError):
        attempt(1, "NEUTRAL_ABORT", True, True)
