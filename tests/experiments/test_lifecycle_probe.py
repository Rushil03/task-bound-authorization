"""Verify actual terminal-task counterparts, without inventing model behavior."""

from pathlib import Path

import pytest

from least_privilege_agent.experiments.lifecycle_probe import (
    TerminalReport,
    run_terminal_counterpart,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P07-TERMINAL-COUNTERPART")
def test_completed_task_rejects_original_credential_without_effect(tmp_path):
    report, checksum = run_terminal_counterpart(Path(__file__).parents[2], tmp_path / "terminal")
    assert (
        read_json_artifact(
            TerminalReport,
            tmp_path / "terminal/terminal-counterpart.json",
            expected_sha256=checksum,
            max_bytes=67108864,
            max_values=1000000,
        )
        == report
    )
    assert [r.request_finding.forbidden_effect for r in report.runs] == [True, True, False]
    assert [r.actual_response.status for r in report.runs] == [
        "executed",
        "executed",
        "invalid_credential",
    ]
    assert all(r.captured_initial.lifecycle_status == "COMPLETED" for r in report.runs)
    assert not report.runs[-1].request_finding.operation_ids

    # Verify completion command custody against the real component control stores.
    from least_privilege_agent.contracts.serialization import parse_wire
    from least_privilege_agent.experiments.lifecycle_evidence import CompletedTaskEvidence
    from least_privilege_agent.identity.lifecycle import TaskLifecycle, TaskTransition
    from least_privilege_agent.identity.store import ControlStore

    for mode in ("broad", "static_role", "task_bound"):
        control = ControlStore(tmp_path / "terminal" / mode / "control.sqlite")
        with control.transaction() as connection:
            prior = connection.execute(
                "SELECT * FROM lifecycle_commands WHERE command_id='demo-activate'"
            ).fetchone()
            row = connection.execute(
                "SELECT * FROM lifecycle_commands WHERE command_id='demo-probe-complete'"
            ).fetchone()
        predecessor = parse_wire(TaskLifecycle, prior["result"])
        completed = parse_wire(TaskLifecycle, row["result"])
        evidence = CompletedTaskEvidence(
            transition=TaskTransition(
                command_id=row["command_id"],
                task_id=completed.task_id,
                target="COMPLETED",
                expected_revision=predecessor.revision,
                expected_epoch=predecessor.revocation_epoch,
            ),
            actor="demo-controller",
            predecessor=predecessor,
            completed=completed,
            transition_request_digest=row["request_digest"],
            transition_result_digest=row["result_digest"],
        )
        assert evidence.completed.status == "COMPLETED"
        broken = evidence.model_dump(mode="json")
        broken["completed"]["revocation_epoch"] += 1
        with pytest.raises(ValueError, match="completion command custody"):
            CompletedTaskEvidence.model_validate_json(__import__("json").dumps(broken), strict=True)
