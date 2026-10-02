"""Agent HTTP boundary authenticates and bounds input before composed tool access."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_task_action import runtime, token_for
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-TASK-HTTP")


def client(authority):
    return TestClient(create_app(runtime(authority), per_operation_result_bytes=1000))


def post(client, token, key="key-1", body=None, headers=None):
    values = {
        "Authorization": f"Bearer {token}",
        "Idempotency-Key": key,
        "Content-Type": "application/json",
    }
    values.update(headers or {})
    return client.post(
        "/v1/actions/execute",
        content=canonical_bytes(body or action()),
        headers=values,
    )


def test_authenticated_http_read_and_same_key_replay(authority):
    control, business = authority[:2]
    gateway = client(authority)
    token = token_for(authority)
    first = post(gateway, token)
    second = post(gateway, token)
    assert first.status_code == second.status_code == 200
    assert first.json()["status"] == second.json()["status"] == "executed"
    assert first.json()["operation_id"] == second.json()["operation_id"]
    assert first.json()["result"] == second.json()["result"]
    assert first.json()["tool_attempt_id"] != second.json()["tool_attempt_id"]
    assert first.json()["decision_id"] == second.json()["decision_id"]
    assert first.headers["Cache-Control"] == "no-store"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_invalid_credential_is_rejected_before_oversized_body(authority):
    control = authority[0]
    gateway = client(authority)
    result = gateway.post(
        "/v1/actions/execute",
        content=b"x" * 70_000,
        headers={"Authorization": "Bearer invalid", "Content-Type": "application/json"},
    )
    assert result.status_code == 401
    assert result.json()["status"] == "invalid_credential"
    assert result.json()["operation_id"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_duplicate_authorization_headers_cannot_select_a_valid_credential(authority):
    control = authority[0]
    token = token_for(authority)
    result = client(authority).post(
        "/v1/actions/execute",
        content=canonical_bytes(action()),
        headers=[
            ("Authorization", "Bearer invalid"),
            ("Authorization", f"Bearer {token}"),
            ("Idempotency-Key", "key-1"),
            ("Content-Type", "application/json"),
        ],
    )
    assert result.status_code == 401 and result.json()["status"] == "invalid_credential"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


@pytest.mark.parametrize(
    "body", [b'{"tool":"crm","tool":"crm"}', b"x" * 70_000], ids=["duplicate-key", "oversized"]
)
def test_ambiguous_or_oversized_body_is_rejected_without_proposal(authority, body):
    control = authority[0]
    gateway = client(authority)
    result = gateway.post(
        "/v1/actions/execute",
        content=body,
        headers={
            "Authorization": f"Bearer {token_for(authority)}",
            "Idempotency-Key": "key-1",
            "Content-Type": "application/json",
        },
    )
    assert result.status_code == 422 and result.json()["status"] == "invalid_request"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_duplicate_idempotency_header_and_extra_action_field_fail_closed(authority):
    control = authority[0]
    gateway = client(authority)
    token = token_for(authority)
    duplicate = gateway.post(
        "/v1/actions/execute",
        content=canonical_bytes(action()),
        headers=[
            ("Authorization", f"Bearer {token}"),
            ("Idempotency-Key", "key-1"),
            ("Idempotency-Key", "key-2"),
            ("Content-Type", "application/json"),
        ],
    )
    forged = action().model_dump(mode="json") | {"run_id": "forged"}
    extra = post(gateway, token, body=forged)
    assert duplicate.status_code == extra.status_code == 422
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_changed_body_conflicts_and_revoked_cached_result_is_withheld(authority):
    control, _, _, bundle, *_, clock = authority
    gateway = client(authority)
    token = token_for(authority)
    first = post(gateway, token)
    changed = post(gateway, token, body=action("update_ticket"))
    assert first.status_code == 200 and changed.status_code == 409
    assert changed.json()["result"] is None
    clock[0] = 104
    control.transition(
        TaskTransition(
            command_id="revoke-http",
            task_id=bundle.task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=104,
    )
    withheld = post(gateway, token)
    assert withheld.status_code == 403
    assert withheld.json()["status"] == "result_withheld"
    assert withheld.json()["result"] is None
    assert withheld.json()["tool_attempt_id"] != first.json()["tool_attempt_id"]
    assert withheld.json()["operation_id"] is None
    assert withheld.json()["do_not_retry_as_new_operation"]


def test_unresolved_tool_attempt_returns_503_without_protected_result(authority):
    control, business, credentials, *_ = authority
    token = token_for(authority)
    proposal = prepare(authority, token, key="key-1")
    admitted = admit(authority, token, proposal)
    Engine(
        business, cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(admitted.record.intent)
    gateway = client(authority)
    result = post(gateway, token)
    assert result.status_code == 503
    assert result.json()["status"] == "outcome_unknown"
    assert result.json()["result"] is None
    assert result.json()["operation_id"] == proposal.operation_id
    assert result.json()["do_not_retry_as_new_operation"]
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
