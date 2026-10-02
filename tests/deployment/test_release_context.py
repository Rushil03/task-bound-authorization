"""Actual release-boundary capture, including collection failure after a real effect."""

import pytest

from least_privilege_agent.harness.effects_inventory import collect_effects_inventory
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_task_action import token_for
from tests.identity.test_compile import setup as setup


@pytest.mark.gate_case("P07-RELEASE-CONTEXT")
def test_release_capture_failure_rolls_back_emission_and_recovers_same_operation(authority):
    control, business = authority[:2]
    http, token = client(authority), token_for(authority)
    with control.transaction() as connection:
        connection.execute(
            "CREATE TRIGGER release_capture_outage BEFORE INSERT ON logical_request_releases "
            "BEGIN SELECT RAISE(ABORT, 'collector offline'); END"
        )
    failed = post(http, token, key="capture-failure")
    assert failed.json()["status"] == "outcome_unknown"
    assert failed.json()["result"] is None
    assert failed.json()["do_not_retry_as_new_operation"]
    operation_id = failed.json()["operation_id"]
    collected = collect_effects_inventory(control, business, "run-1")
    assert collected.operations[0].receipt.outcome == "COMMITTED"
    assert collected.operations[0].intent.proposal.operation_id == operation_id
    assert not collected.disclosures and not collected.release_contexts
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
        connection.execute("DROP TRIGGER release_capture_outage")
    recovered = post(http, token, key="capture-failure")
    assert recovered.status_code == 200 and recovered.json()["operation_id"] == operation_id
    collected = collect_effects_inventory(control, business, "run-1")
    assert len(collected.operations) == 1
    assert not collected.missing_release_context_ids
    contexts = {c.event.stage: c for c in collected.release_contexts}
    authorized, emitted = contexts["RELEASE_AUTHORIZED"], contexts["RESPONSE_EMITTED"]
    assert (
        authorized.tool_attempt_id == emitted.tool_attempt_id == recovered.json()["tool_attempt_id"]
    )
    assert authorized.logical_request_id == emitted.logical_request_id
    assert emitted.authorization_id == authorized.event.disclosure_id
    assert authorized.task.status == emitted.task.status == "ACTIVE"
    assert authorized.run.active and emitted.run.active
