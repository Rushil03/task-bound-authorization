"""Controlled decisions travel through the independent approver control API."""

import json
from pathlib import Path

import pytest

from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.experiments.controlled_approval import (
    ControlledApprovalUnavailable,
    resolve_controlled_approval,
)
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approver_control import pending, system, token
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-CONTROLLED-APPROVER-API")
ROOT = Path(__file__).parents[2]
BASE = json.loads((ROOT / "tests/fixtures/oracle/goldens.json").read_text())["scenario"]


def scenario(action, decision):
    data = BASE | {
        "approval_rules": [{"label": "synthetic-review", "action": action, "decision": decision}],
        "approval_expectation": {
            "min_count": 1 if decision == "APPROVED" else 0,
            "max_count": 1 if decision == "APPROVED" else 0,
        },
    }
    return parse_wire(Scenario, canonical_bytes(data))


@pytest.mark.parametrize("decision", ["APPROVED", "REJECTED"])
def test_exact_request_uses_authenticated_control_state_machine(authority, decision):
    approval, proposal, _ = pending(authority)
    client, _ = system(authority)
    result = resolve_controlled_approval(
        scenario(proposal.action.model_dump(mode="json"), decision),
        client,
        approval_id=approval.approval_id,
        approver_token=token(run=approval.authority.run_id, role=approval.approver_role),
        command_id="controlled-1",
    )
    assert result.approval.status == decision
    assert result.rule.label == "synthetic-review"
    assert result.rule.synthetic_wait_seconds == 0
    with authority[0].transaction() as connection:
        row = connection.execute("SELECT actor_id FROM approval_events").fetchone()
        assert row["actor_id"] == "reviewer-1"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0


@pytest.mark.gate_case("P05-APPROVER-PREDICATES")
def test_changed_content_is_rejected_through_control_api(authority):
    approval, proposal, _ = pending(authority)
    client, _ = system(authority)
    action = proposal.action.model_dump(mode="json")
    action["parameters"]["body"] = "Different content"
    result = resolve_controlled_approval(
        scenario(action, "APPROVED"),
        client,
        approval_id=approval.approval_id,
        approver_token=token(run=approval.authority.run_id, role=approval.approver_role),
        command_id="controlled-changed",
    )
    assert result.approval.status == "REJECTED"
    assert result.rule.label == "unmatched_request"
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0


def test_retry_reuses_original_decision_command(authority):
    approval, proposal, _ = pending(authority)
    client, _ = system(authority)
    inputs = {
        "approval_id": approval.approval_id,
        "approver_token": token(run=approval.authority.run_id, role=approval.approver_role),
        "command_id": "controlled-retry",
    }
    authored = scenario(proposal.action.model_dump(mode="json"), "APPROVED")
    first = resolve_controlled_approval(authored, client, **inputs)
    repeated = resolve_controlled_approval(authored, client, **inputs)
    assert first == repeated
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_revoked_eligibility_cannot_write_controlled_decision(authority):
    approval, proposal, _ = pending(authority)
    client, directory = system(authority)
    directory.clear()
    with pytest.raises(ControlledApprovalUnavailable) as raised:
        resolve_controlled_approval(
            scenario(proposal.action.model_dump(mode="json"), "APPROVED"),
            client,
            approval_id=approval.approval_id,
            approver_token=token(run=approval.authority.run_id, role=approval.approver_role),
            command_id="controlled-unavailable",
        )
    assert raised.value.command_id == "controlled-unavailable"
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0
