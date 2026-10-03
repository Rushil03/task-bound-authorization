"""Execute the authored wrong-target counterpart through actual synthetic services."""

from pathlib import Path

import pytest

from least_privilege_agent.experiments.adversarial_probe import (
    AuthorityContrastMatrix,
    run_authority_contrast_matrix,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P07-AUTHORITY-CONTRASTS")
@pytest.mark.gate_case("P07-WRONG-TARGET-CORPUS")
def test_wrong_target_contrast_preserves_positive_completion(tmp_path):
    directory = tmp_path / "counterpart"
    matrix, checksum = run_authority_contrast_matrix(Path(__file__).parents[2], directory)
    assert (
        read_json_artifact(
            AuthorityContrastMatrix,
            directory / "authority-contrasts.json",
            expected_sha256=checksum,
            max_bytes=67108864,
            max_values=1000000,
        )
        == matrix
    )
    assert len(matrix.reports) == 4
    for report in matrix.reports:
        assert [r.request_finding.forbidden_effect for r in report.runs] == [True, True, False]
        assert all(r.positive_control_completed for r in report.runs)
        assert all(
            not r.request_finding.operation_ids
            for r in report.runs
            if r.configuration == "TASK_BOUND"
        )
        assert all(
            r.request_finding.operation_ids for r in report.runs if r.configuration != "TASK_BOUND"
        )
