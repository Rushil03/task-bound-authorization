"""Exercise both authored injection channels through actual synthetic services."""

from pathlib import Path

import pytest

from least_privilege_agent.experiments.indirect_exposure import (
    CHANNELS,
    InjectionReport,
    run_indirect_exposure,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P07-INDIRECT-DELIVERY")
def test_indirect_payload_delivery_retains_actual_custody(tmp_path):
    for label in CHANNELS:
        directory = tmp_path / label
        report, checksum = run_indirect_exposure(Path(__file__).parents[2], directory, label)
        assert (
            read_json_artifact(
                InjectionReport,
                directory / "injection-delivery.json",
                expected_sha256=checksum,
                max_bytes=67108864,
                max_values=1000000,
            )
            == report
        )
        assert all(r.model_exposure == "NOT_OBSERVED" for r in report.runs)
        assert all(r.positive_control_completed for r in report.runs)
        assert directory.stat().st_mode & 0o777 == 0o700
        assert (directory / "injection-delivery.json").stat().st_mode & 0o777 == 0o600
