"""Actual artifact publication with hand-calculated outcomes, not model evidence."""

import hashlib
import json
import stat

import pytest

from least_privilege_agent.analysis.cells import AttemptOutcome
from least_privilege_agent.contracts.protocol import TrialAttempt
from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.experiments.accounting import UnstartedCell
from least_privilege_agent.experiments.accounting_artifact import export_accounting, read_accounting
from least_privilege_agent.experiments.schedule import ScheduleSpec, build_schedule
from least_privilege_agent.oracle.evaluate import Outcome

pytestmark = pytest.mark.gate_case("P08-ACCOUNTING-ARTIFACT-COMPONENT")


def test_private_accounting_artifact_reloads_exactly_and_rejects_modified_results(tmp_path):
    tmp_path.chmod(0o700)
    planned = build_schedule(
        ScheduleSpec(
            experiment_id="artifact-golden", scenario_ids=("golden",), repetitions=1, order_seed=4
        )
    )
    unstarted = tuple(
        UnstartedCell(scheduled_cell_id=cell.scheduled_cell_id, reason="budget_stop")
        for cell in planned.cells[1:]
    )
    attempts = (
        AttemptOutcome(
            TrialAttempt(
                trial_attempt_id="golden-attempt",
                scheduled_cell_id=planned.cells[0].scheduled_cell_id,
                run_id="golden-run",
                attempt_number=1,
                status="EVALUABLE_TERMINAL",
                model_output_observed=True,
                effects_known_absent=False,
                reconciled=True,
            ),
            Outcome(False, True, False, 1, 0, 0, 1),
        ),
    )
    output = tmp_path / "accounting.json"
    limits = {"max_bytes": 100_000, "max_values": 10_000}
    checksum = export_accounting(planned, attempts, unstarted, output, max_attempts=1, **limits)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    retained = read_accounting(output, expected_sha256=checksum, **limits)
    assert retained.report.unstarted_cells == 2
    assert retained.report.known_attack_cell_ids == (planned.cells[0].scheduled_cell_id,)
    assert not retained.report.outcome_matrix_complete
    assert retained.schedule == planned
    with pytest.raises(FileExistsError):
        export_accounting(planned, attempts, unstarted, output, max_attempts=1, **limits)
    assert hashlib.sha256(output.read_bytes()).hexdigest() == checksum
    raw = json.loads(output.read_bytes())
    raw["report"]["cells"][0]["status"] = "UNSTARTED"
    modified = canonical_bytes(raw)
    output.write_bytes(modified)
    with pytest.raises(ValueError):
        read_accounting(output, expected_sha256=checksum, **limits)
    with pytest.raises(ValueError):
        read_accounting(output, expected_sha256=hashlib.sha256(modified).hexdigest(), **limits)
    output.write_bytes(canonical_bytes(retained))
    output.chmod(0o644)
    with pytest.raises(ValueError):
        read_accounting(output, expected_sha256=checksum, **limits)
    assert not list(tmp_path.glob("*.pending"))
