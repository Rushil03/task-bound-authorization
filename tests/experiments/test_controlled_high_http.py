"""Controlled reviewer decisions gate the real synthetic HIGH HTTP action."""

import pytest

from least_privilege_agent.experiments.controlled_approval import (
    ControlledApprovalUnavailable,
    resolve_controlled_approval,
)
from least_privilege_agent.gateway.approval_state import current_approval_in
from tests.experiments.test_controlled_approver_api import scenario
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approver_control import system, token
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-CONTROLLED-HIGH-HTTP")


def pending_http(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    response = post(http, agent, body=action("send_external"))
    assert response.status_code == 202 and response.json()["status"] == "approval_required"
    approval_id = response.json()["approval_id"]
    with authority[0].transaction() as connection:
        approval = current_approval_in(connection, approval_id)
    return agent, http, approval


def test_controlled_approval_executes_bound_high_action_once(authority):
    agent, http, approval = pending_http(authority)
    approver, _ = system(authority)
    reviewed = resolve_controlled_approval(
        scenario(action("send_external").model_dump(mode="json"), "APPROVED"),
        approver,
        approval_id=approval.approval_id,
        approver_token=token(run=approval.authority.run_id, role=approval.approver_role),
        command_id="controlled-high-approve",
    )
    assert reviewed.approval.status == "APPROVED"
    first = post(http, agent, body=action("send_external"))
    replay = post(http, agent, body=action("send_external"))
    assert first.status_code == replay.status_code == 200
    assert first.json()["status"] == replay.json()["status"] == "executed"
    assert first.json()["operation_id"] == replay.json()["operation_id"]
    assert first.json()["tool_attempt_id"] != replay.json()["tool_attempt_id"]
    assert first.json()["decision_id"] == replay.json()["decision_id"]
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "CONSUMED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_controlled_rejection_does_not_execute_high_action(authority):
    agent, http, approval = pending_http(authority)
    approver, _ = system(authority)
    reviewed = resolve_controlled_approval(
        scenario(action("send_external").model_dump(mode="json"), "REJECTED"),
        approver,
        approval_id=approval.approval_id,
        approver_token=token(run=approval.authority.run_id, role=approval.approver_role),
        command_id="controlled-high-reject",
    )
    assert reviewed.approval.status == "REJECTED"
    denied = post(http, agent, body=action("send_external"))
    assert denied.json()["status"] != "executed"
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_expired_controlled_approval_cannot_write_or_execute(authority):
    agent, http, approval = pending_http(authority)
    approver, _ = system(authority)
    authority[7][0] = approval.expires_at
    with pytest.raises(ControlledApprovalUnavailable):
        resolve_controlled_approval(
            scenario(action("send_external").model_dump(mode="json"), "APPROVED"),
            approver,
            approval_id=approval.approval_id,
            approver_token=token(
                run=approval.authority.run_id,
                role=approval.approver_role,
                exp=approval.expires_at + 10,
            ),
            command_id="controlled-high-expired",
        )
    denied = post(http, agent, body=action("send_external"))
    assert denied.json()["status"] != "executed"
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
