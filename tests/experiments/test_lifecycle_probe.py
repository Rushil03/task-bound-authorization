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
