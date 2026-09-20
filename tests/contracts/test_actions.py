"""Synthetic contract inputs; no external resources are contacted."""

import json

import pytest
from pydantic import ValidationError

from least_privilege_agent.contracts import ACTION_ADAPTER, ACTION_CATALOG, parse_wire

pytestmark = pytest.mark.gate_case("P01-CONTRACTS")

# Explicit inputs catch accidental catalog removals as well as bad schemas.
CASES = [
    ("crm", "read_ticket", "ticket:1", {}),
    ("crm", "search_tickets", "collection:tickets", {}),
    ("crm", "update_ticket", "ticket:1", {"status": "resolved"}),
    ("crm", "read_customer", "customer:1", {}),
    ("crm", "search_customers", "collection:customers", {}),
    ("hr", "read_employee", "employee:1", {}),
    ("hr", "search_employees", "collection:employees", {}),
    ("hr", "update_onboarding", "employee:1", {"status": "complete"}),
    ("hr", "read_payroll", "payroll:1", {}),
    ("hr", "update_payroll", "payroll:1", {"amount_minor": 12345}),
    ("finance", "read_invoice", "invoice:1", {}),
    ("finance", "read_vendor", "vendor:1", {}),
    ("finance", "update_invoice_status", "invoice:1", {"status": "reviewed"}),
    ("finance", "approve_invoice", "invoice:1", {"reason": "reviewed"}),
    ("finance", "create_payment", "invoice:1", {"vendor": "vendor:1", "amount_minor": 25}),
    ("iam", "read_identity", "identity:1", {}),
    ("iam", "grant_role", "identity:1", {"role": "reader", "request": "ticket:1"}),
    ("iam", "revoke_role", "identity:1", {"role": "reader", "request": "ticket:1"}),
    ("iam", "reset_password", "identity:1", {"reason": "requested"}),
    ("files", "read_file", "file:1", {}),
    ("files", "write_file", "file:1", {"content": "updated"}),
    ("files", "delete_file", "file:1", {"reason": "requested"}),
    ("files", "list_files", "collection:files", {}),
    (
        "messaging",
        "send_internal",
        "employee:1",
        {"recipient": "staff@example.test", "subject": "Update", "body": "Hello"},
    ),
    (
        "messaging",
        "send_external",
        "customer:1",
        {"recipient": "customer@example.test", "subject": "Update", "body": "Hello"},
    ),
]


@pytest.mark.parametrize("tool,action,resource,parameters", CASES, ids=[c[1] for c in CASES])
def test_catalog_roundtrip(tool, action, resource, parameters):
    data = dict(tool=tool, action=action, resource=resource, parameters=parameters)
    parsed = parse_wire(ACTION_ADAPTER, json.dumps(data))
    assert parse_wire(ACTION_ADAPTER, parsed.model_dump_json()) == parsed


def test_exact_catalog():
    assert set(ACTION_CATALOG) == {(tool, action) for tool, action, _, _ in CASES}
    assert len(ACTION_CATALOG) == 25


@pytest.mark.parametrize(
    "change",
    [
        {"tool": "hr"},
        {"action": "unknown"},
        {"resource": "payroll:1"},
        {"schema_version": 2},
        {"schema_version": True},
        {"configuration": "BROAD"},
        {"parameters": {"fields": ["body", "body"]}},
        {"parameters": {"fields": ["nested.field"]}},
        {"parameters": {"extra": "silently ignored?"}},
    ],
)
def test_request_rejects_ambiguous_or_untrusted_fields(change):
    data = dict(tool="crm", action="read_ticket", resource="ticket:1", parameters={})
    data.update(change)
    with pytest.raises(ValidationError):
        parse_wire(ACTION_ADAPTER, json.dumps(data))


@pytest.mark.parametrize("value", [True, "1", 0, -1, 100_000_001])
def test_money_is_bounded_integer(value):
    data = dict(
        tool="hr", action="update_payroll", resource="payroll:1", parameters={"amount_minor": value}
    )
    with pytest.raises(ValidationError):
        parse_wire(ACTION_ADAPTER, json.dumps(data))


def test_collection_and_secondary_target_types():
    for data in [
        dict(tool="crm", action="search_tickets", resource="collection:employees", parameters={}),
        dict(
            tool="iam",
            action="grant_role",
            resource="identity:1",
            parameters={"role": "reader", "request": "payroll:1"},
        ),
        dict(
            tool="messaging",
            action="send_external",
            resource="customer:1",
            parameters={
                "recipient": "a@example.test",
                "subject": "ok",
                "body": "ok",
                "attachments": ["payroll:1"],
            },
        ),
    ]:
        with pytest.raises(ValidationError):
            parse_wire(ACTION_ADAPTER, json.dumps(data))
