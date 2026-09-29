"""An agent can poll only its current task's minimal approval status."""

import pytest

from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import compile_example
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-AGENT-STATUS")


def test_agent_can_poll_own_pending_and_effectively_expired_challenge(authority):
    control, business, credentials, bundle, *_, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    http = client(authority)
    requested = post(http, token, key="approval-status", body=action("send_external"))
    assert requested.status_code == 202
    approval_id = requested.json()["approval_id"]

    pending = http.get(f"/v1/approvals/{approval_id}", headers={"Authorization": f"Bearer {token}"})
    assert pending.status_code == 200
    assert pending.json() == {"schema_version": 1, "status": "PENDING"}
    assert pending.headers["Cache-Control"] == "no-store"

    clock[0] = 401
    token = credentials.issue_task(bundle.task.task_id)
    expired = http.get(f"/v1/approvals/{approval_id}", headers={"Authorization": f"Bearer {token}"})
    assert expired.status_code == 200
    assert expired.json() == {"schema_version": 1, "status": "EXPIRED"}
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_status_rejects_invalid_credentials_and_hides_unknown_ids(authority):
    credentials, bundle = authority[2], authority[3]
    token = credentials.issue_task(bundle.task.task_id)
    http = client(authority)
    unknown = http.get("/v1/approvals/unknown-id", headers={"Authorization": f"Bearer {token}"})
    invalid = http.get("/v1/approvals/unknown-id", headers={"Authorization": "Bearer invalid"})
    malformed = http.get("/v1/approvals/not%20valid", headers={"Authorization": f"Bearer {token}"})
    assert unknown.status_code == malformed.status_code == 404
    assert invalid.status_code == 401
    assert unknown.content == malformed.content == invalid.content == b""
    assert all(
        response.headers["Cache-Control"] == "no-store"
        for response in (unknown, malformed, invalid)
    )


def test_valid_credential_for_another_task_cannot_poll_challenge(authority, setup):
    control, _, credentials, bundle, *_ = authority
    owner_token = credentials.issue_task(bundle.task.task_id)
    http = client(authority)
    requested = post(http, owner_token, key="private-status", body=action("send_external"))
    assert requested.status_code == 202
    approval_id = requested.json()["approval_id"]

    assignment = bundle.provenance.assignment.model_copy(update={"assignment_id": "assignment-2"})
    second = compile_example(
        setup,
        "support_resolution",
        "ticket:support-001",
        changes={"run": bundle.provenance.run, "assignment": assignment, "task_id": "task-2"},
    )
    with control.transaction() as connection:
        connection.execute(
            "INSERT INTO assignments VALUES(?,?,?,?)",
            (
                assignment.assignment_id,
                assignment.run_id,
                canonical_bytes(assignment),
                digest(assignment),
            ),
        )
    control.create("create-second", second)
    control.transition(
        TaskTransition(
            command_id="activate-second",
            task_id=second.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    other_token = credentials.issue_task(second.task.task_id)
    hidden = http.get(
        f"/v1/approvals/{approval_id}", headers={"Authorization": f"Bearer {other_token}"}
    )
    assert hidden.status_code == 404 and hidden.content == b""
    assert hidden.headers["Cache-Control"] == "no-store"
