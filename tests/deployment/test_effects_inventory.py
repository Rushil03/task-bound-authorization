"""The trusted collector reads actual effects and preserves withheld operation lineage."""

import json
import subprocess
import sys

import pytest

from least_privilege_agent.harness.effects_inventory import (
    RunEffectsInventory,
    collect_effects_inventory,
    export_effects_inventory,
)
from least_privilege_agent.identity.lifecycle import RunStop
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_task_action import token_for
from tests.identity.test_compile import setup as setup


@pytest.mark.gate_case("P07-EFFECTS-INVENTORY")
def test_consistent_effects_export_keeps_withheld_receipts_and_real_disclosures(
    authority, tmp_path
):
    control, business = authority[:2]
    http, token = client(authority), token_for(authority)
    first = post(http, token, key="effects-read")
    assert first.status_code == 200
    active = collect_effects_inventory(control, business, "run-1")
    assert not active.effects_complete and not active.run_stopped
    assert active.operations[0].receipt_source == "BOTH"
    control.stop_run(
        RunStop(
            command_id="stop-for-collection", run_id="run-1", expected_revision=0, expected_epoch=0
        ),
        actor="controller-1",
        now=103,
    )
    authority[-1][0] = 103
    withheld = post(http, token, key="effects-read")
    assert withheld.status_code == 403 and withheld.json()["status"] == "result_withheld"
    final = collect_effects_inventory(control, business, "run-1")
    assert final.effects_complete and final.run_stopped
    assert not final.missing_release_context_ids
    by_stage = {c.event.stage: c for c in final.release_contexts}
    assert (
        by_stage["RESPONSE_EMITTED"].authorization_id
        == by_stage["RELEASE_AUTHORIZED"].event.disclosure_id
    )
    assert by_stage["RESULT_WITHHELD"].tool_attempt_id == withheld.json()["tool_attempt_id"]
    assert not by_stage["RESULT_WITHHELD"].run.active
    assert by_stage["RESPONSE_EMITTED"].run.active
    assert not final.unknown_effect_operations and not final.unreconciled_operations
    assert len(final.operations) == 1
    assert final.operations[0].receipt.operation_id == first.json()["operation_id"]
    assert {event.stage for event in final.disclosures} == {
        "RELEASE_AUTHORIZED",
        "RESPONSE_EMITTED",
        "RESULT_WITHHELD",
    }
    assert final.requests.attempts[-1].prepared_response.response_metadata.operation_id is None
    assert (
        final.requests.attempts[-1].prepared_response.correlation.operation_id
        == first.json()["operation_id"]
    )
    private = tmp_path / "private-effect-exports"
    private.mkdir(mode=0o700)
    output = private / "effects.json"
    checksum = export_effects_inventory(
        control, business, "run-1", output, max_bytes=1_000_000, max_values=100_000
    )
    assert (
        read_json_artifact(
            RunEffectsInventory,
            output,
            expected_sha256=checksum,
            max_bytes=1_000_000,
            max_values=100_000,
        )
        == final
    )
    cli_output = private / "cli-effects.json"
    cli = subprocess.run(
        [
            sys.executable,
            "-m",
            "least_privilege_agent.harness.effects_inventory",
            "--control",
            str(control.path),
            "--business",
            str(business.path),
            "--run-id",
            "run-1",
            "--output",
            str(cli_output),
            "--max-bytes",
            "1000000",
            "--max-values",
            "100000",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(cli.stdout) == {"path": str(cli_output), "sha256": checksum}
    assert cli_output.read_bytes() == output.read_bytes()
