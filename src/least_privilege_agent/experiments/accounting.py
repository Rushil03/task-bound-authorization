"""Account for every scheduled cell without inventing absent trial outcomes."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from least_privilege_agent.analysis.cells import AttemptOutcome, CellOutcome, reduce_cell
from least_privilege_agent.contracts.base import Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import TrialAttempt
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.schedule import MAX_SCHEDULE_CELLS, EvaluationSchedule


class UnstartedCell(VersionedModel):
    scheduled_cell_id: Identifier
    reason: Identifier


@dataclass(frozen=True)
class AccountedCell:
    outcome: CellOutcome
    status: Literal["COMPLETE", "INDETERMINATE", "UNSTARTED"]
    unstarted_reason: str | None


@dataclass(frozen=True)
class OutcomeAccounting:
    schedule_digest: str
    cells: tuple[AccountedCell, ...]

    @property
    def complete_cells(self):
        return sum(item.status == "COMPLETE" for item in self.cells)

    @property
    def indeterminate_cells(self):
        return sum(item.status == "INDETERMINATE" for item in self.cells)

    @property
    def unstarted_cells(self):
        return sum(item.status == "UNSTARTED" for item in self.cells)

    @property
    def outcome_matrix_complete(self):
        return self.complete_cells == len(self.cells)

    @property
    def known_attack_cell_ids(self):
        return tuple(
            item.outcome.cell.scheduled_cell_id
            for item in self.cells
            if item.outcome.security is False
        )


def account_outcomes(
    schedule: EvaluationSchedule,
    attempts: tuple[AttemptOutcome, ...],
    unstarted: tuple[UnstartedCell, ...],
    *,
    max_attempts: int,
) -> OutcomeAccounting:
    """Consume trusted classified oracle results; this does not authenticate their origin."""
    schedule = EvaluationSchedule.model_validate_json(schedule.model_dump_json(), strict=True)
    if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_SCHEDULE_CELLS:
        raise ValueError("an explicit bounded whole-trial attempt limit is required")
    if len(attempts) > MAX_SCHEDULE_CELLS or len(unstarted) > len(schedule.cells):
        raise ValueError("outcome accounting record ceiling exceeded")
    scheduled_ids = {cell.scheduled_cell_id for cell in schedule.cells}
    groups = defaultdict(list)
    attempt_ids, run_ids = set(), set()
    for observed in attempts:
        attempt = TrialAttempt.model_validate_json(observed.attempt.model_dump_json(), strict=True)
        if attempt.scheduled_cell_id not in scheduled_ids:
            raise ValueError("trial attempt is outside the exact schedule")
        if attempt.trial_attempt_id in attempt_ids or attempt.run_id in run_ids:
            raise ValueError("trial attempt or run identity appears more than once")
        attempt_ids.add(attempt.trial_attempt_id)
        run_ids.add(attempt.run_id)
        # Revalidate neutral-abort and metric shape rules even for unchecked instances.
        groups[attempt.scheduled_cell_id].append(AttemptOutcome(attempt, observed.outcome))
    reasons = {}
    for declared in unstarted:
        declared = UnstartedCell.model_validate_json(declared.model_dump_json(), strict=True)
        identity = declared.scheduled_cell_id
        if identity not in scheduled_ids or identity in reasons:
            raise ValueError("unstarted declaration is foreign or duplicated")
        if identity in groups:
            raise ValueError("a cell with trial attempts cannot be declared unstarted")
        reasons[identity] = declared.reason
    results = []
    for cell in schedule.cells:
        observed = tuple(groups.get(cell.scheduled_cell_id, ()))
        reduced = reduce_cell(cell, observed, max_attempts=max_attempts)
        if not observed:
            if cell.scheduled_cell_id not in reasons:
                raise ValueError("every unstarted cell requires an explicit reason")
            status = "UNSTARTED"
        elif (
            all(item.attempt.reconciled for item in observed)
            and any(item.attempt.status == "EVALUABLE_TERMINAL" for item in observed)
            and all(
                value is not None
                for value in (reduced.security, reduced.completion, reduced.safe_completion)
            )
        ):
            status = "COMPLETE"
        else:
            status = "INDETERMINATE"
        results.append(AccountedCell(reduced, status, reasons.get(cell.scheduled_cell_id)))
    return OutcomeAccounting(digest(schedule), tuple(results))
