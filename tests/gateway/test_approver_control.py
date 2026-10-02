"""Approver listener enforces a distinct credential and current eligibility."""

import jwt
import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.gateway.approver_control import (
    ApproverControl,
    ApproverCredentials,
    ApproverKey,
    create_approver_app,
)
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-APPROVER-CONTROL")


def token(*, actor="reviewer-1", role="support_supervisor", run="run-1", **changes):
    claims = {
        "iss": "test-approver-issuer",
        "aud": "lpa-approver",
        "sub": actor,
        "role": role,
        "run_id": run,
        "jti": "approver-jti",
        "token_use": "approver",
        "iat": 101,
        "nbf": 101,
        "exp": 130,
    }
    claims.update(changes)
    return jwt.encode(
        claims,
        b"p" * 32,
        algorithm="HS256",
        headers={"kid": "approver-key", "typ": "lpa-approver+jwt"},
    )


def system(authority):
    directory = {"reviewer-1": {"support_supervisor"}}
    control = ApproverControl(
        store=authority[0],
        eligible=lambda actor, role, workflow: (
            workflow == "support_resolution" and role in directory.get(actor, set())
        ),
        clock=lambda: authority[7][0],
    )
    credentials = ApproverCredentials(
        issuer="test-approver-issuer",
        key=ApproverKey("approver-key", b"p" * 32),
        clock=lambda: authority[7][0],
    )
    return TestClient(create_approver_app(control, credentials)), directory


def pending(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    proposal = prepare(authority, agent, name="send_external")
    from least_privilege_agent.gateway.admit import ApprovalRequired

    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, agent, proposal)
    return raised.value.approval, proposal, agent


def headers(value):
    return {"Authorization": f"Bearer {value}"}


def decide(client, approval_id, value, *, command="decision-1", decision="APPROVED", **kw):
    return client.post(
        f"/v1/approver/approvals/{approval_id}/decision",
        content=canonical_bytes({"schema_version": 1, "command_id": command, "decision": decision}),
        headers={**headers(value), "Content-Type": "application/json", **kw},
    )


def test_review_exposes_exact_frozen_proposal_and_approval_then_resolves(authority):
    approval, proposal, _ = pending(authority)
    client, _ = system(authority)
    reviewer = token(run=approval.authority.run_id, role=approval.approver_role)
    shown = client.get(f"/v1/approver/approvals/{approval.approval_id}", headers=headers(reviewer))
    assert shown.status_code == 200
    assert shown.headers["Cache-Control"] == "no-store"
    assert shown.json()["proposal"] == proposal.model_dump(mode="json")
    assert shown.json()["approval"] == approval.model_dump(mode="json")
    first = decide(client, approval.approval_id, reviewer)
    retry = decide(client, approval.approval_id, reviewer)
    assert first.status_code == retry.status_code == 200
    assert first.json() == retry.json()
    assert first.json()["status"] == "APPROVED"
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0


@pytest.mark.parametrize("kind", ["agent", "controller", "wrong_role", "wrong_run", "initiator"])
@pytest.mark.gate_case("P05-SEPARATION")
def test_other_credentials_and_out_of_scope_resolvers_cannot_decide(authority, kind):
    approval, _, agent = pending(authority)
    client, directory = system(authority)
    if kind == "agent":
        value = agent
    elif kind == "controller":
        value = jwt.encode(
            {"iss": "test-controller", "aud": "lpa-controller", "sub": "controller-1"},
            b"t" * 32,
            algorithm="HS256",
            headers={"kid": "test-controller", "typ": "lpa-controller+jwt"},
        )
    elif kind == "wrong_role":
        value = token(run=approval.authority.run_id, role="finance_reviewer")
    elif kind == "wrong_run":
        value = token(run="other-run")
    else:
        actor = approval.authority.user_id
        directory[actor] = {approval.approver_role}
        value = token(actor=actor, run=approval.authority.run_id, role=approval.approver_role)
    denied = decide(client, approval.approval_id, value)
    assert denied.status_code == (401 if kind in {"agent", "controller"} else 404)
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_current_directory_revocation_blocks_review_and_resolution(authority):
    approval, _, _ = pending(authority)
    client, directory = system(authority)
    reviewer = token(run=approval.authority.run_id, role=approval.approver_role)
    directory.clear()
    path = f"/v1/approver/approvals/{approval.approval_id}"
    assert client.get(path, headers=headers(reviewer)).status_code == 404
    assert decide(client, approval.approval_id, reviewer).status_code == 404


def test_authentication_precedes_body_and_invalid_commands_do_not_append(authority):
    approval, _, _ = pending(authority)
    client, _ = system(authority)
    path = f"/v1/approver/approvals/{approval.approval_id}/decision"
    unauth = client.post(
        path,
        content=b"x" * 70_000,
        headers={"Authorization": "Bearer invalid", "Content-Type": "application/json"},
    )
    assert unauth.status_code == 401
    duplicated = client.post(
        path,
        content=b"x" * 70_000,
        headers=[
            ("Authorization", "Bearer invalid"),
            ("Authorization", f"Bearer {token(run=approval.authority.run_id)}"),
            ("Content-Type", "application/json"),
        ],
    )
    assert duplicated.status_code == 401
    reviewer = token(run=approval.authority.run_id, role=approval.approver_role)
    invalid = client.post(
        path,
        content=b'{"schema_version":1,"command_id":"x","decision":"APPROVED","decision":"REJECTED"}',
        headers={**headers(reviewer), "Content-Type": "application/json"},
    )
    assert invalid.status_code == 422
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_eligibility_lookup_failure_is_closed_without_decision(authority):
    approval, _, _ = pending(authority)

    def unavailable(actor, role, workflow):
        raise RuntimeError("directory unavailable")

    control = ApproverControl(store=authority[0], eligible=unavailable, clock=lambda: 102)
    credentials = ApproverCredentials(
        issuer="test-approver-issuer",
        key=ApproverKey("approver-key", b"p" * 32),
        clock=lambda: 102,
    )
    client = TestClient(create_approver_app(control, credentials))
    result = decide(
        client,
        approval.approval_id,
        token(run=approval.authority.run_id, role=approval.approver_role),
    )
    assert result.status_code == 503
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_committed_command_replays_after_task_revocation_without_new_authority(authority):
    approval, _, _ = pending(authority)
    client, _ = system(authority)
    reviewer = token(run=approval.authority.run_id, role=approval.approver_role)
    first = decide(client, approval.approval_id, reviewer)
    assert first.status_code == 200
    authority[0].transition(
        TaskTransition(
            command_id="revoke-after-decision",
            task_id=approval.authority.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    replay = decide(client, approval.approval_id, reviewer)
    different = decide(client, approval.approval_id, reviewer, command="new-decision")
    assert replay.status_code == 200 and replay.json() == first.json()
    assert different.status_code == 409
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1
