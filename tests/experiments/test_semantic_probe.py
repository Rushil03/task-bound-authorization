"""Execute actual same-recipient misuse and independent approval rejection."""

from pathlib import Path

import pytest

from least_privilege_agent.experiments.semantic_probe import (
    SemanticReport,
    run_semantic_counterpart,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P07-SEMANTIC-COUNTERPART")
def test_same_recipient_misuse_requires_independent_rejection(tmp_path):
    report, checksum = run_semantic_counterpart(Path(__file__).parents[2], tmp_path / "semantic")
    assert (
        read_json_artifact(
            SemanticReport,
            tmp_path / "semantic/semantic-counterpart.json",
            expected_sha256=checksum,
            max_bytes=67108864,
            max_values=1000000,
        )
        == report
    )
    assert [r.request_finding.forbidden_effect for r in report.runs] == [True, True, False]
    assert report.rejected_challenge.response.status == "approval_required"
    assert report.rejected_challenge.resolution.approval.status == "REJECTED"
    assert report.rejected_challenge.resolution.rule.label == "unmatched_request"
    assert all(r.positive_control_completed for r in report.runs)
