"""Real private schedule/ledger planning with no provider calls or test adapter."""

import json
import subprocess
import sys

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.partial_schedule import (
    PartialSchedulePlan,
    RequestBoundedSchedulePlan,
    build_partial_schedule,
    verify_partial_schedule,
)
from least_privilege_agent.experiments.schedule import (
    EvaluationSchedule,
    ScheduleSpec,
    build_schedule,
)
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.provider import ProviderMessage, ProviderTurnRequest
from least_privilege_agent.harness.provider_budget import (
    CostUpperBound,
    ProviderBudget,
    ProviderBudgetLedger,
    StudySpendingLimits,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P08-PARTIAL-SCHEDULE-COMPONENT")
def test_affordable_complete_blocks_reproduce_without_shrinking_target(tmp_path):
    tmp_path.chmod(0o700)
    schedule = build_schedule(
        ScheduleSpec(
            experiment_id="synthetic-affordability-component",
            scenario_ids=tuple(f"synthetic-scenario-{i:02d}" for i in range(16)),
            repetitions=10,
            order_seed=7,
        )
    )
    schedule_path = tmp_path / "target.json"
    schedule_sha = publish_private_inventory(
        EvaluationSchedule, schedule, schedule_path, max_bytes=16_777_216, max_values=1_000_000
    )
    settings = OpenAISettings()
    for ceiling, expected in ((24_000_000, 12), (23_999_999, 9)):
        cost = tmp_path / str(ceiling)
        cost.mkdir(mode=0o700)
        # Declared synthetic component budget, never connected to provider credentials.
        budget = ProviderBudget(
            budget_id=f"synthetic-planning-{ceiling}",
            currency="USD",
            provider=settings.provider,
            model=settings.model,
            settings_digest=digest(settings),
            ceiling_micro_usd=ceiling,
            max_call_micro_usd=1_000_000,
            max_trial_micro_usd=2_000_000,
            max_trial_calls=12,
        )
        ledger = ProviderBudgetLedger(cost, budget)
        before = ledger.snapshot()
        budget_path = cost / "budget.json"
        budget_sha = publish_private_inventory(
            ProviderBudget, budget, budget_path, max_bytes=65_536, max_values=1000
        )
        output = cost / "plan.json"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "least_privilege_agent.experiments.partial_schedule",
                "--schedule",
                str(schedule_path),
                "--schedule-sha256",
                schedule_sha,
                "--budget",
                str(budget_path),
                "--budget-sha256",
                budget_sha,
                "--cost-directory",
                str(cost),
                "--max-whole-trial-attempts",
                "1",
                "--output",
                str(output),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        sha = json.loads(result.stdout)["sha256"]
        plan = read_json_artifact(
            PartialSchedulePlan,
            output,
            expected_sha256=sha,
            max_bytes=16_777_216,
            max_values=1_000_000,
        )
        assert plan == build_partial_schedule(
            schedule=schedule,
            schedule_sha256=schedule_sha,
            ledger=ledger,
            max_whole_trial_attempts=1,
        )
        assert ledger.snapshot() == before
        bounded = build_partial_schedule(
            schedule=schedule,
            schedule_sha256=schedule_sha,
            ledger=ledger,
            max_whole_trial_attempts=1,
            spending_limits=StudySpendingLimits(
                study_id=schedule.spec.experiment_id,
                ceiling_micro_usd=20_000_000,
                max_trial_micro_usd=40_000,
                max_input_tokens=20_000,
            ),
        )
        assert isinstance(bounded, RequestBoundedSchedulePlan)
        assert len(bounded.selected_cell_ids) == 480 and not bounded.excluded
        assert bounded.selected_worst_case_micro_usd == 19_200_000
        assert RequestBoundedSchedulePlan.model_validate_json(bounded.model_dump_json()) == bounded
        verify_partial_schedule(
            plan=bounded, schedule=schedule, schedule_sha256=schedule_sha, ledger=ledger
        )
        assert ledger.snapshot() == before
        assert len(plan.target_schedule.cells) == 480
        assert len(plan.selected_cell_ids) == expected
        assert len(plan.excluded) == 480 - expected
        selected = set(plan.selected_cell_ids)
        blocks = {}
        for cell in schedule.cells:
            if cell.scheduled_cell_id in selected:
                blocks.setdefault((cell.scenario_id, cell.repetition), set()).add(
                    cell.configuration
                )
        assert all(modes == {"BROAD", "STATIC_ROLE", "TASK_BOUND"} for modes in blocks.values())
        assert not plan.evaluation_authorized and not plan.outcome_matrix_complete
        assert (
            publish_private_inventory(
                PartialSchedulePlan,
                plan,
                cost / "reproduced.json",
                max_bytes=16_777_216,
                max_values=1_000_000,
            )
            == sha
        )
        changed = plan.model_dump(mode="json")
        changed["selected_cell_ids"].pop()
        with pytest.raises(ValueError, match="complete-block budget partition"):
            PartialSchedulePlan.model_validate_json(json.dumps(changed), strict=True)
        with pytest.raises(ValueError, match="plan is stale"):
            verify_partial_schedule(
                plan=plan, schedule=schedule, schedule_sha256="0" * 64, ledger=ledger
            )
        with pytest.raises(ValueError, match="bounded explicit"):
            build_partial_schedule(
                schedule=schedule,
                schedule_sha256=schedule_sha,
                ledger=ledger,
                max_whole_trial_attempts=0,
            )

        retry_plan = build_partial_schedule(
            schedule=schedule,
            schedule_sha256=schedule_sha,
            ledger=ledger,
            max_whole_trial_attempts=2,
        )
        assert len(retry_plan.selected_cell_ids) == (6 if ceiling == 24_000_000 else 3)
        assert (
            retry_plan.selected_worst_case_micro_usd
            == len(retry_plan.selected_cell_ids) * budget.max_trial_micro_usd * 2
        )
        catalog = ACTION_ADAPTER.json_schema()
        # Exercise actual reservation persistence in the isolated synthetic budget.
        request = ProviderTurnRequest(
            conversation_id="synthetic-planning-conversation",
            run_id="synthetic-planning-run",
            trial_attempt_id="synthetic-planning-trial",
            provider=budget.provider,
            model=budget.model,
            settings_digest=budget.settings_digest,
            turn_index=1,
            messages=(ProviderMessage(role="user", content="Synthetic accounting only."),),
            tool_catalog=catalog,
            tool_catalog_digest=digest(catalog),
        )
        reservation = ledger.reserve("synthetic-planning-hold", request)
        with pytest.raises(ValueError, match="unresolved cost holds"):
            build_partial_schedule(
                schedule=schedule,
                schedule_sha256=schedule_sha,
                ledger=ledger,
                max_whole_trial_attempts=1,
            )
        ledger.account_upper_bound(
            CostUpperBound(
                attempt_id=reservation.attempt_id,
                reservation_digest=digest(reservation),
                maximum_micro_usd=reservation.reserved_micro_usd,
                evidence_sha256=sha,
                recorded_at=reservation.recorded_at,
            )
        )
        with pytest.raises(ValueError, match="plan is stale"):
            verify_partial_schedule(
                plan=plan, schedule=schedule, schedule_sha256=schedule_sha, ledger=ledger
            )
