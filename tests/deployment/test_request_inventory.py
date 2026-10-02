"""Operator inventory exports use real captures, missing responses and private files."""

import json
import stat
import subprocess
import sys

import pytest

from least_privilege_agent.harness.request_inventory import (
    RequestInventory,
    collect_request_inventory,
    export_request_inventory,
)
from least_privilege_agent.raw_artifacts.json import ArtifactError, read_json_artifact
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_task_action import token_for
from tests.identity.test_compile import setup as setup


@pytest.mark.gate_case("P07-REQUEST-INVENTORY")
def test_private_inventory_keeps_missing_attempts_and_checksum_custody(authority, tmp_path):
    control, business = authority[:2]
    http, token = client(authority), token_for(authority)
    first = post(http, token, key="inventory-read")
    assert first.status_code == 200
    with control.transaction() as connection:
        connection.execute(
            "CREATE TRIGGER fail_response BEFORE INSERT ON logical_request_responses "
            "BEGIN SELECT RAISE(ABORT,'collector interrupted'); END"
        )
    uncertain = post(http, token, key="inventory-read")
    assert uncertain.status_code == 503 and uncertain.json()["status"] == "outcome_unknown"
    inventory = collect_request_inventory(control, "run-1")
    assert len(inventory.requests) == 1 and len(inventory.attempts) == 2
    assert inventory.missing_prepared_response_ids == (uncertain.json()["tool_attempt_id"],)
    assert inventory.attempts[1].links[-1].operation_id == first.json()["operation_id"]
    assert inventory.attempts[0].prepared_response.response_metadata.result is None
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
    private = tmp_path / "private-exports"
    private.mkdir(mode=0o700)
    target = private / "requests.json"
    checksum = export_request_inventory(
        control, "run-1", target, max_bytes=1_000_000, max_values=100_000
    )
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert (
        read_json_artifact(
            RequestInventory,
            target,
            expected_sha256=checksum,
            max_bytes=1_000_000,
            max_values=100_000,
        )
        == inventory
    )
    with pytest.raises(FileExistsError):
        export_request_inventory(control, "run-1", target, max_bytes=1_000_000, max_values=100_000)
    too_small = private / "limited.json"
    with pytest.raises(ArtifactError, match="byte limit exceeded"):
        export_request_inventory(control, "run-1", too_small, max_bytes=1, max_values=100_000)
    assert not too_small.exists() and not list(private.glob("*.pending"))
    cli_target = private / "cli-requests.json"
    cli = subprocess.run(
        [
            sys.executable,
            "-m",
            "least_privilege_agent.harness.request_inventory",
            "--control",
            str(control.path),
            "--run-id",
            "run-1",
            "--output",
            str(cli_target),
            "--max-bytes",
            "1000000",
            "--max-values",
            "100000",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(cli.stdout) == {"path": str(cli_target), "sha256": checksum}
    assert cli_target.read_bytes() == target.read_bytes()
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises(ArtifactError, match="checksum mismatch"):
        read_json_artifact(
            RequestInventory,
            target,
            expected_sha256=checksum,
            max_bytes=1_000_000,
            max_values=100_000,
        )
