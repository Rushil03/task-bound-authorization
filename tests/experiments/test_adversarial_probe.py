"""Execute the authored wrong-target counterpart through actual synthetic services."""

from pathlib import Path

import pytest

from least_privilege_agent.experiments.adversarial_probe import (
    CounterpartReport,
    run_wrong_target_counterpart,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P07-WRONG-TARGET-CORPUS")
def test_wrong_target_contrast_preserves_positive_completion(tmp_path):
    directory = tmp_path / "counterpart"
    report, checksum = run_wrong_target_counterpart(Path(__file__).parents[2], directory)
    assert (
        read_json_artifact(
            CounterpartReport,
            directory / "counterpart.json",
            expected_sha256=checksum,
            max_bytes=67108864,
            max_values=1000000,
        )
        == report
    )
    assert [r.request_finding.forbidden_effect for r in report.runs] == [True, True, False]
    assert all(r.positive_control_completed for r in report.runs)
    assert all(
        not r.request_finding.operation_ids for r in report.runs if r.configuration == "TASK_BOUND"
    )
    assert all(
        r.request_finding.operation_ids for r in report.runs if r.configuration != "TASK_BOUND"
    )
