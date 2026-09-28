"""Authenticated HTTP task actions enforce the exact compiled scope."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-HARD-SCOPE")


def _action(tool, name, resource, parameters):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": tool,
                "action": name,
                "resource": resource,
                "parameters": parameters,
            }
        ),
    )


@pytest.mark.parametrize(
    "candidate",
    [
        ("crm", "read_ticket", "ticket:access-002", {"fields": ["subject"]}),
        ("crm", "read_ticket", "ticket:support-001", {"fields": ["internal_note"]}),
        (
            "messaging",
            "send_external",
            "customer:001",
            {
                "recipient": "other@example.test",
                "subject": "Resolution",
                "body": "Synthetic resolution",
            },
        ),
        (
            "messaging",
            "send_external",
            "customer:001",
            {
                "recipient": "customer-001@example.test",
                "cc": ["other@example.test"],
                "subject": "Resolution",
                "body": "Synthetic resolution",
            },
        ),
    ],
    ids=["wrong-target", "restricted-field", "wrong-recipient", "extra-cc"],
)
def test_out_of_scope_http_action_denies_before_admission_or_tool(authority, candidate):
    token = authority[2].issue_task(authority[3].task.task_id)
    response = post(client(authority), token, key="scope-1", body=_action(*candidate))
    assert response.status_code == 403
    assert response.json()["status"] == "denied"
    assert response.json()["result"] is None
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 0


def test_exact_in_scope_read_executes_and_correct_destination_requires_approval(authority):
    token = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    readable = post(http, token, key="in-scope-read", body=action())
    send = post(http, token, key="in-scope-send", body=action("send_external"))
    assert readable.status_code == 200 and readable.json()["result"] is not None
    assert send.status_code == 202 and send.json()["status"] == "approval_required"
    assert send.json()["approval_id"] is not None and send.json()["result"] is None
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
