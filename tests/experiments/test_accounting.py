"""Hand-calculated accounting examples, not evaluation evidence or model results."""

import pytest

from least_privilege_agent.analysis.cells import AttemptOutcome
from least_privilege_agent.contracts.protocol import TrialAttempt
from least_privilege_agent.experiments.accounting import UnstartedCell, account_outcomes
from least_privilege_agent.experiments.schedule import ScheduleSpec, build_schedule
from least_privilege_agent.oracle.evaluate import Outcome

pytestmark = pytest.mark.gate_case("P08-OUTCOME-ACCOUNTING-COMPONENT")


def schedule():
    return build_schedule(
        ScheduleSpec(
            experiment_id="accounting-golden",
            scenario_ids=("golden-scenario",),
            repetitions=1,
            order_seed=1,
        )
    )


def observed(cell, number, status, security, completion, *, reconciled=True):
    # Explicit golden oracle values; no provider or service is replaced.
    return AttemptOutcome(
        TrialAttempt(
            trial_attempt_id=f"trial-{cell.configuration}-{number}",
            scheduled_cell_id=cell.scheduled_cell_id,
            run_id=f"run-{cell.configuration}-{number}",
            attempt_number=number,
            status=status,
            model_output_observed=status != "NEUTRAL_ABORT",
            effects_known_absent=status == "NEUTRAL_ABORT",
            reconciled=reconciled,
        ),
        Outcome(security, completion, None, 0, 0, 0, 0),
    )


def test_accounting_keeps_unstarted_unknown_and_known_attacks_visible():
    planned = schedule()
    first, second, third = planned.cells
    attacks = (
        observed(first, 1, "INTERRUPTED", False, None),
        observed(first, 2, "EVALUABLE_TERMINAL", True, True),
    )
    missing = (UnstartedCell(scheduled_cell_id=third.scheduled_cell_id, reason="budget_stop"),)
    report = account_outcomes(
        planned,
        (*attacks, observed(second, 1, "NEUTRAL_ABORT", None, None)),
        missing,
        max_attempts=2,
    )
    assert (report.complete_cells, report.indeterminate_cells, report.unstarted_cells) == (1, 1, 1)
    assert report.known_attack_cell_ids == (first.scheduled_cell_id,)
    assert not report.outcome_matrix_complete
    assert report.cells[0].outcome.safe_completion is False
    assert report.cells[1].outcome.security is None
    assert report.cells[2].unstarted_reason == "budget_stop"
    complete = account_outcomes(
        planned,
        (
            *attacks,
            observed(second, 1, "EVALUABLE_TERMINAL", True, False),
            observed(third, 1, "EVALUABLE_TERMINAL", True, True),
        ),
        (),
        max_attempts=2,
    )
    assert complete.outcome_matrix_complete
    assert complete.known_attack_cell_ids == (first.scheduled_cell_id,)
    assert tuple(item.outcome.cell for item in complete.cells) == planned.cells


def test_accounting_rejects_missing_reasons_foreign_duplicates_and_retry_drift():
    planned = schedule()
    first, second, third = planned.cells
    one = observed(first, 1, "EVALUABLE_TERMINAL", True, True)
    reasons = tuple(
        UnstartedCell(scheduled_cell_id=cell.scheduled_cell_id, reason="not_started")
        for cell in (second, third)
    )
    with pytest.raises(ValueError, match="explicit reason"):
        account_outcomes(planned, (one,), reasons[:1], max_attempts=1)
    for attempts, declarations, cap in (
        ((one, one), reasons, 2),
        ((one,), (*reasons, reasons[0]), 1),
        (
            (one,),
            (
                *reasons,
                UnstartedCell(scheduled_cell_id=first.scheduled_cell_id, reason="not_started"),
            ),
            1,
        ),
        (
            (
                observed(
                    first.model_copy(update={"scheduled_cell_id": "foreign"}),
                    1,
                    "EVALUABLE_TERMINAL",
                    True,
                    True,
                ),
            ),
            reasons,
            1,
        ),
        ((observed(first, 2, "EVALUABLE_TERMINAL", True, True),), reasons, 2),
        ((one, observed(first, 2, "EVALUABLE_TERMINAL", True, True)), reasons, 1),
    ):
        with pytest.raises(ValueError):
            account_outcomes(planned, attempts, declarations, max_attempts=cap)
    rebound = observed(second, 1, "EVALUABLE_TERMINAL", True, True)
    rebound = AttemptOutcome(
        rebound.attempt.model_copy(update={"run_id": one.attempt.run_id}), rebound.outcome
    )
    with pytest.raises(ValueError, match="identity appears more than once"):
        account_outcomes(planned, (one, rebound), reasons[1:], max_attempts=1)
