"""Provider-free affordability planning; no trial admission or spending reservation."""

import argparse
import json
import os
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import (
    Count,
    Digest,
    Identifier,
    PositiveCount,
    VersionedModel,
)
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.accounting import UnstartedCell
from least_privilege_agent.experiments.schedule import MAX_SCHEDULE_CELLS, EvaluationSchedule
from least_privilege_agent.harness.provider_budget import (
    ProviderBudget,
    ProviderBudgetLedger,
    StudySpendingLimits,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact

LIMIT = 16_777_216


def _selection(schedule, remaining, trial_cap, attempts):
    blocks = {}
    for cell in schedule.cells:
        key = (cell.scenario_id, cell.repetition)
        blocks.setdefault(key, []).append(cell.scheduled_cell_id)
    schedule_digest = digest(schedule)
    ordered = sorted(
        blocks,
        key=lambda key: (
            digest(
                {
                    "schedule_digest": schedule_digest,
                    "scenario_id": key[0],
                    "repetition": key[1],
                    "algorithm": "sha256-block-sort-v1",
                }
            ),
            key,
        ),
    )
    capacity = remaining // (3 * trial_cap * attempts)
    chosen = {cell for key in ordered[:capacity] for cell in blocks[key]}
    return tuple(
        cell.scheduled_cell_id for cell in schedule.cells if cell.scheduled_cell_id in chosen
    )


class PartialSchedulePlan(VersionedModel):
    scope: Literal["POINT_IN_TIME_AFFORDABILITY_PLAN"] = "POINT_IN_TIME_AFFORDABILITY_PLAN"
    target_schedule: EvaluationSchedule
    target_schedule_sha256: Digest
    target_schedule_digest: Digest
    budget: ProviderBudget
    ledger_snapshot_digest: Digest
    remaining_micro_usd: Count
    max_whole_trial_attempts: PositiveCount = Field(le=MAX_SCHEDULE_CELLS)
    selection_algorithm: Literal["sha256-block-sort-v1"] = "sha256-block-sort-v1"
    selected_cell_ids: tuple[Identifier, ...]
    excluded: tuple[UnstartedCell, ...]
    selected_worst_case_micro_usd: Count
    evaluation_authorized: Literal[False] = False
    outcome_matrix_complete: Literal[False] = False

    @property
    def trial_cap(self):
        return self.budget.max_trial_micro_usd

    @property
    def available_budget(self):
        return self.remaining_micro_usd

    @model_validator(mode="after")
    def exact_affordable_partition(self):
        schedule = self.target_schedule
        selected = _selection(
            schedule,
            self.available_budget,
            self.trial_cap,
            self.max_whole_trial_attempts,
        )
        ids = set(selected)
        excluded = tuple(
            UnstartedCell(scheduled_cell_id=c.scheduled_cell_id, reason="PLANNED_BUDGET_EXCLUSION")
            for c in schedule.cells
            if c.scheduled_cell_id not in ids
        )
        cost = len(selected) * self.trial_cap * self.max_whole_trial_attempts
        if (
            self.target_schedule_digest != digest(schedule)
            or self.remaining_micro_usd > self.budget.ceiling_micro_usd
            or self.selected_cell_ids != selected
            or self.excluded != excluded
            or self.selected_worst_case_micro_usd != cost
            or cost > self.remaining_micro_usd
        ):
            raise ValueError(
                "affordability plan differs from exact complete-block budget partition"
            )
        return self


class RequestBoundedSchedulePlan(PartialSchedulePlan):
    schema_version: Literal[2] = 2
    scope: Literal["REQUEST_BOUNDED_AFFORDABILITY_PLAN"] = "REQUEST_BOUNDED_AFFORDABILITY_PLAN"
    spending_limits: StudySpendingLimits

    @property
    def trial_cap(self):
        return self.spending_limits.max_trial_micro_usd

    @property
    def available_budget(self):
        return min(self.remaining_micro_usd, self.spending_limits.ceiling_micro_usd)

    @model_validator(mode="after")
    def scoped_limits(self):
        if (
            self.spending_limits.study_id != self.target_schedule.spec.experiment_id
            or self.spending_limits.ceiling_micro_usd > self.budget.ceiling_micro_usd
            or self.trial_cap > self.budget.max_trial_micro_usd
        ):
            raise ValueError("study spending limits differ from schedule or approved budget")
        return self


def build_partial_schedule(
    *, schedule, schedule_sha256, ledger, max_whole_trial_attempts, spending_limits=None
):
    if (
        type(max_whole_trial_attempts) is not int
        or not 1 <= max_whole_trial_attempts <= MAX_SCHEDULE_CELLS
    ):
        raise ValueError("bounded explicit whole-trial attempt cap required")
    schedule = EvaluationSchedule.model_validate_json(schedule.model_dump_json(), strict=True)
    snapshot = ledger.snapshot()
    if snapshot.unresolved_attempt_ids:
        raise ValueError("reconcile unresolved cost holds before affordability planning")
    selected = _selection(
        schedule,
        snapshot.remaining_micro_usd
        if spending_limits is None
        else min(snapshot.remaining_micro_usd, spending_limits.ceiling_micro_usd),
        snapshot.budget.max_trial_micro_usd
        if spending_limits is None
        else spending_limits.max_trial_micro_usd,
        max_whole_trial_attempts,
    )
    selected_ids = set(selected)
    plan_type = PartialSchedulePlan if spending_limits is None else RequestBoundedSchedulePlan
    return plan_type(
        **({} if spending_limits is None else {"spending_limits": spending_limits}),
        target_schedule=schedule,
        target_schedule_sha256=schedule_sha256,
        target_schedule_digest=digest(schedule),
        budget=snapshot.budget,
        ledger_snapshot_digest=digest(snapshot),
        remaining_micro_usd=snapshot.remaining_micro_usd,
        max_whole_trial_attempts=max_whole_trial_attempts,
        selected_cell_ids=selected,
        excluded=tuple(
            UnstartedCell(scheduled_cell_id=c.scheduled_cell_id, reason="PLANNED_BUDGET_EXCLUSION")
            for c in schedule.cells
            if c.scheduled_cell_id not in selected_ids
        ),
        selected_worst_case_micro_usd=len(selected)
        * (
            snapshot.budget.max_trial_micro_usd
            if spending_limits is None
            else spending_limits.max_trial_micro_usd
        )
        * max_whole_trial_attempts,
    )


def verify_partial_schedule(*, plan, schedule, schedule_sha256, ledger):
    expected = build_partial_schedule(
        schedule=schedule,
        schedule_sha256=schedule_sha256,
        ledger=ledger,
        max_whole_trial_attempts=plan.max_whole_trial_attempts,
        spending_limits=getattr(plan, "spending_limits", None),
    )
    if plan != expected:
        raise ValueError("schedule or shared budget snapshot changed; plan is stale")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schedule", required=True, type=Path)
    parser.add_argument("--schedule-sha256", required=True)
    parser.add_argument("--budget", required=True, type=Path)
    parser.add_argument("--budget-sha256", required=True)
    parser.add_argument("--cost-directory", required=True, type=Path)
    parser.add_argument("--max-whole-trial-attempts", required=True, type=int)
    parser.add_argument("--spending-limits", type=Path)
    parser.add_argument("--spending-limits-sha256")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if bool(args.spending_limits) != bool(args.spending_limits_sha256):
            raise ValueError("study limits require both private file and checksum")
        limits = (
            read_json_artifact(
                StudySpendingLimits,
                args.spending_limits,
                expected_sha256=args.spending_limits_sha256,
                max_bytes=65_536,
                max_values=1000,
                expected_owner_uid=os.getuid(),
                expected_mode=0o600,
            )
            if args.spending_limits is not None
            else None
        )
        schedule = read_json_artifact(
            EvaluationSchedule,
            args.schedule,
            expected_sha256=args.schedule_sha256,
            max_bytes=LIMIT,
            max_values=1_000_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        budget = read_json_artifact(
            ProviderBudget,
            args.budget,
            expected_sha256=args.budget_sha256,
            max_bytes=65_536,
            max_values=1000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        if not (args.cost_directory / "provider-costs.sqlite").is_file():
            raise ValueError("existing shared cost ledger required")
        if not 1 <= args.max_whole_trial_attempts <= MAX_SCHEDULE_CELLS:
            raise ValueError("bounded explicit whole-trial attempt cap required")
        ledger = ProviderBudgetLedger(args.cost_directory.absolute(), budget)
        plan = build_partial_schedule(
            schedule=schedule,
            schedule_sha256=args.schedule_sha256,
            ledger=ledger,
            max_whole_trial_attempts=args.max_whole_trial_attempts,
            spending_limits=limits,
        )
        verify_partial_schedule(
            plan=plan, schedule=schedule, schedule_sha256=args.schedule_sha256, ledger=ledger
        )
        checksum = publish_private_inventory(
            type(plan), plan, args.output.absolute(), max_bytes=LIMIT, max_values=1_000_000
        )
    except OSError, ValueError, RuntimeError:
        parser.exit(
            1, "affordability planning unavailable; verify sources and existing shared ledger\n"
        )
    print(
        json.dumps(
            {
                "sha256": checksum,
                "target_cells": len(schedule.cells),
                "selected_cells": len(plan.selected_cell_ids),
                "excluded_cells": len(plan.excluded),
                "evaluation_authorized": False,
                "outcome_matrix_complete": False,
            }
        )
    )


if __name__ == "__main__":
    main()
