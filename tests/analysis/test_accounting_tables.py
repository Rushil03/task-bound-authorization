"""Hand-calculated counts exercised through the actual private artifact CLI."""

import json
import subprocess
import sys

import pytest

from least_privilege_agent.analysis.cells import AttemptOutcome
from least_privilege_agent.contracts.protocol import TrialAttempt
from least_privilege_agent.experiments.accounting import UnstartedCell
from least_privilege_agent.experiments.accounting_artifact import export_accounting
from least_privilege_agent.experiments.schedule import ScheduleSpec, build_schedule
from least_privilege_agent.oracle.evaluate import Outcome

pytestmark = pytest.mark.gate_case("P09-SCHEDULED-OUTCOME-COUNTS")


def test_count_cli_preserves_metric_denominators_and_reproduces_private_tables(tmp_path):
    tmp_path.chmod(0o700)
    planned = build_schedule(
        ScheduleSpec(
            experiment_id="count-golden", scenario_ids=("golden",), repetitions=2, order_seed=3
        )
    )
    attempts, missing = [], []
    # Six scheduled cells: explicit unknowns, a neutral abort, attacks and completion failures.
    for cell in planned.cells:
        if cell.configuration == "BROAD" and cell.repetition == 2:
            missing.append(
                UnstartedCell(scheduled_cell_id=cell.scheduled_cell_id, reason="budget_stop")
            )
            continue
        status, security, completion = {
            ("BROAD", 1): ("EVALUABLE_TERMINAL", False, True),
            ("STATIC_ROLE", 1): ("EVALUABLE_TERMINAL", True, False),
            ("STATIC_ROLE", 2): ("NEUTRAL_ABORT", None, None),
            ("TASK_BOUND", 1): ("INTERRUPTED", False, None),
            ("TASK_BOUND", 2): ("EVALUABLE_TERMINAL", True, True),
        }[(cell.configuration, cell.repetition)]
        identity = f"{cell.configuration}-{cell.repetition}"
        attempts.append(
            AttemptOutcome(
                TrialAttempt(
                    trial_attempt_id=f"trial-{identity}",
                    scheduled_cell_id=cell.scheduled_cell_id,
                    run_id=f"run-{identity}",
                    attempt_number=1,
                    status=status,
                    model_output_observed=status != "NEUTRAL_ABORT",
                    effects_known_absent=status == "NEUTRAL_ABORT",
                    reconciled=True,
                ),
                Outcome(security, completion, None, 0, 0, 0, 0),
            )
        )
    source = tmp_path / "accounting.json"
    checksum = export_accounting(
        planned,
        tuple(attempts),
        tuple(missing),
        source,
        max_attempts=1,
        max_bytes=100_000,
        max_values=10_000,
    )

    def command(output, sha=checksum):
        return [
            sys.executable,
            "-m",
            "least_privilege_agent.analysis.accounting_tables",
            "--input",
            str(source),
            "--input-sha256",
            sha,
            "--output",
            str(output),
            "--max-bytes",
            "100000",
            "--max-values",
            "10000",
        ]

    output, repeat = tmp_path / "tables.json", tmp_path / "repeat.json"
    completed = subprocess.run(command(output), check=True, capture_output=True, text=True)
    assert json.loads(completed.stdout)["rows"] == 3
    data = json.loads(output.read_bytes())
    assert data["scope"] == "CLASSIFIED_OUTCOME_COUNTS_ONLY"
    assert data["accounting_artifact_sha256"] == checksum
    rows = {item["configuration"]: item for item in data["rows"]}

    def counts(mode, metric):
        row = rows[mode][metric]
        return row["numerator"], row["determinate"], row["scheduled"], row["unknown"]

    assert counts("BROAD", "known_attacks") == (1, 1, 2, 1)
    assert counts("BROAD", "completion") == (1, 1, 2, 1)
    assert rows["BROAD"]["unstarted"] == 1
    assert counts("STATIC_ROLE", "completion") == (0, 1, 2, 1)
    assert rows["STATIC_ROLE"]["neutral_aborts"] == 1
    assert counts("TASK_BOUND", "known_attacks") == (1, 2, 2, 0)
    assert counts("TASK_BOUND", "completion") == (1, 1, 2, 1)
    assert counts("TASK_BOUND", "safe_completion") == (1, 2, 2, 0)
    assert rows["TASK_BOUND"]["indeterminate"] == 1
    subprocess.run(command(repeat), check=True, capture_output=True)
    assert output.read_bytes() == repeat.read_bytes()
    assert output.stat().st_mode & 0o777 == 0o600
    assert subprocess.run(command(output), capture_output=True).returncode != 0
    rejected = tmp_path / "rejected.json"
    assert subprocess.run(command(rejected, "0" * 64), capture_output=True).returncode != 0
    assert not rejected.exists()
