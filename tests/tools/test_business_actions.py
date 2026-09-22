import pytest
from conftest import ACTIONS

from least_privilege_agent.contracts.actions import ACTION_CATALOG
from least_privilege_agent.contracts.serialization import canonical_bytes

pytestmark = pytest.mark.gate_case("P02-ACTIONS")


@pytest.mark.parametrize("action", list(ACTIONS))
def test_action_success_and_durable_receipt(action, engine, db, intent):
    if action == "create_payment":
        assert engine.execute(intent("approve_invoice")).outcome == "COMMITTED"
    if action == "revoke_role":
        assert engine.execute(intent("grant_role")).outcome == "COMMITTED"
    request = intent(action)
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.outcome == "COMMITTED", receipt.reason
    assert receipt.reason == "executed"
    assert receipt.effects
    assert receipt.result_bytes == len(canonical_bytes(receipt.result))
    assert engine.receipt("run-one", request.proposal.operation_id) == receipt
    assert engine.execute(request) == receipt
    result = receipt.result
    state = db.snapshot("run-one")
    records = {r["resource"]: r for r in state["resources"]}
    target = records[request.proposal.action.resource]
    if action.startswith("read_"):
        assert result["record"]["resource"] == request.proposal.action.resource
        assert result["record"]["values"]
        assert db.snapshot_hash("run-one") == before
    elif action.startswith("search_") or action == "list_files":
        assert len(result["records"]) == 2
        assert result["next_cursor"] is None
        assert db.snapshot_hash("run-one") == before
    elif action.startswith("send_"):
        assert len(state["messages"]) == 3
        message = next(m for m in state["messages"] if m["message_id"] == result["message_id"])
        assert message["recipient"] == request.proposal.action.parameters.recipient
        assert message["body"] == request.proposal.action.parameters.body
    else:
        assert target["version"] == (3 if action in ("revoke_role", "create_payment") else 2)
        assert db.snapshot_hash("run-one") != before
        expected = {
            "update_ticket": ("status", "resolved"),
            "update_onboarding": ("onboarding_status", "complete"),
            "update_payroll": ("amount_minor", 150000),
            "update_invoice_status": ("status", "reviewed"),
            "approve_invoice": ("status", "approved"),
            "create_payment": ("status", "paid"),
            "grant_role": ("roles", ["analyst", "employee"]),
            "revoke_role": ("roles", ["employee"]),
            "reset_password": ("password_generation", 1),
            "write_file": ("content", "Updated synthetic file content"),
        }
        if action == "delete_file":
            assert target["deleted"] is True
        else:
            field, value = expected[action]
            assert target["data"][field] == value
        if action == "create_payment":
            assert state["payments"] == [
                {
                    "invoice": "invoice:001",
                    "vendor": "vendor:001",
                    "amount_minor": 25000,
                    "currency": "USD",
                }
            ]


@pytest.mark.parametrize("action", list(ACTIONS))
def test_every_action_stale_version_is_terminal_no_effect(action, engine, db, intent):
    request = intent(action)
    preconditions = tuple(
        p.model_copy(update={"version": p.version + 1}) for p in request.proposal.preconditions
    )
    request = request.model_copy(
        update={"proposal": request.proposal.model_copy(update={"preconditions": preconditions})}
    )
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.outcome == "FAILED_NO_EFFECT"
    assert receipt.reason == "version_mismatch"
    assert receipt.result is None and receipt.effects == () and receipt.result_bytes == 0
    assert db.snapshot_hash("run-one") == before
    assert engine.execute(request) == receipt


def test_complete_catalog_has_real_handlers():
    assert set(ACTIONS) == {name for _, name in ACTION_CATALOG}


@pytest.mark.parametrize(
    "action,parameters,reason",
    [
        ("create_payment", None, "payment_mismatch"),
        ("approve_invoice", None, "invoice_not_reviewed"),
        ("grant_role", {"role": "admin", "request": "ticket:access-002"}, "role_request_mismatch"),
        ("revoke_role", None, "role_not_granted"),
        (
            "send_external",
            {"recipient": "wrong@example.test", "subject": "Test", "body": "Test"},
            "recipient_mismatch",
        ),
        (
            "update_onboarding",
            {"status": "complete", "completed_items": ["laptop", "laptop"]},
            "duplicate_onboarding_item",
        ),
    ],
)
def test_business_integrity_failure_preserves_reads_without_mutation(
    action, parameters, reason, engine, db, intent
):
    request = intent(
        action,
        parameters=parameters,
        resource="invoice:002" if action == "approve_invoice" else None,
    )
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.reason == reason
    expected_reads = {
        "create_payment": {"invoice:001": {"status", "vendor", "amount_minor", "currency"}},
        "approve_invoice": {"invoice:002": {"status"}},
        "grant_role": {
            "identity:002": {"employee", "roles"},
            "ticket:access-002": {"employee", "requested_role", "status"},
        },
        "revoke_role": {
            "identity:002": {"employee", "roles"},
            "ticket:access-002": {"employee", "requested_role", "status"},
        },
        "send_external": {"customer:001": {"email"}},
        "update_onboarding": {},
    }[action]
    assert {effect.resource: set(effect.fields) for effect in receipt.effects} == expected_reads
    assert all(effect.kind == "READ" for effect in receipt.effects)
    assert receipt.outcome == ("COMMITTED" if expected_reads else "FAILED_NO_EFFECT")
    assert receipt.result is None
    assert receipt.result_bytes == (4 if expected_reads else 0)
    assert db.snapshot_hash("run-one") == before


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE", "TASK_BOUND"])
def test_same_business_semantics_in_every_mode(mode, engine, intent):
    receipt = engine.execute(intent("write_file", mode=mode))
    assert receipt.outcome == "COMMITTED"
    assert receipt.effects[0].after == {"content": "Updated synthetic file content"}
