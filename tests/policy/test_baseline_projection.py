"""Baseline projections use current classified records without task bindings."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, ACTION_CATALOG
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.policy.baseline_projection import project_baseline_action
from least_privilege_agent.policy.projection import ProjectionDenied
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture

pytestmark = pytest.mark.gate_case("P04-BASELINE-PROJECTION")


@pytest.fixture
def metadata(tmp_path):
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    business = Database(tmp_path / "business.sqlite")
    business.initialize()
    business.seed("run-baseline", fixture)
    return business.metadata(
        "run-baseline",
        MetadataRequest(resources=tuple(item.resource for item in fixture.resources)),
    )


def action(tool, name, resource, parameters):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {"tool": tool, "action": name, "resource": resource, "parameters": parameters}
        ),
    )


CASES = (
    ("crm", "read_ticket", "ticket:access-002", {"fields": ["subject"]}),
    ("crm", "update_ticket", "ticket:access-002", {"status": "closed"}),
    ("crm", "read_customer", "customer:001", {}),
    ("hr", "read_employee", "employee:001", {}),
    ("hr", "update_onboarding", "employee:001", {"status": "complete"}),
    ("hr", "read_payroll", "payroll:001", {}),
    ("hr", "update_payroll", "payroll:001", {"amount_minor": 100}),
    ("finance", "read_invoice", "invoice:001", {}),
    ("finance", "read_vendor", "vendor:001", {}),
    ("finance", "update_invoice_status", "invoice:001", {"status": "reviewed"}),
    ("finance", "approve_invoice", "invoice:001", {"reason": "approved"}),
    ("finance", "create_payment", "invoice:001", {"vendor": "vendor:001", "amount_minor": 100}),
    ("iam", "read_identity", "identity:001", {}),
    ("iam", "grant_role", "identity:001", {"role": "analyst", "request": "ticket:access-002"}),
    ("iam", "revoke_role", "identity:001", {"role": "analyst", "request": "ticket:access-002"}),
    ("iam", "reset_password", "identity:001", {"reason": "reset"}),
    ("files", "read_file", "file:001", {}),
    ("files", "write_file", "file:001", {"content": "updated"}),
    ("files", "delete_file", "file:001", {"reason": "expired"}),
    (
        "messaging",
        "send_internal",
        "employee:001",
        {"recipient": "employee@example.test", "subject": "hello", "body": "hello"},
    ),
    (
        "messaging",
        "send_external",
        "customer:001",
        {
            "recipient": "customer@example.test",
            "subject": "hello",
            "body": "hello",
            "attachments": ["file:001"],
        },
    ),
)


@pytest.mark.parametrize("tool,name,resource,parameters", CASES, ids=[row[1] for row in CASES])
def test_every_non_search_action_has_classified_projection(
    metadata, tool, name, resource, parameters
):
    assert {row[1] for row in CASES} == {
        name
        for _, name in ACTION_CATALOG
        if name not in {"search_tickets", "search_customers", "search_employees", "list_files"}
    }
    projected = project_baseline_action(metadata, action(tool, name, resource, parameters))
    assert projected.action.tool == tool and projected.action.action == name
    assert projected.target == resource
    assert resource in {selection.resource for selection in projected.selections}
    assert projected.affected_sensitivities


def test_wrong_task_target_remains_available_to_baseline_projection(metadata):
    projected = project_baseline_action(
        metadata, action("crm", "read_ticket", "ticket:access-002", {"fields": ["subject"]})
    )
    assert projected.selections[0].resource == "ticket:access-002"
    assert projected.selections[0].read_fields == ("subject",)
    assert projected.selections[0].write_fields == ()


def test_secondary_resources_and_only_required_fields_are_selected(metadata):
    payment = project_baseline_action(
        metadata,
        action(
            "finance",
            "create_payment",
            "invoice:001",
            {"vendor": "vendor:001", "amount_minor": 100},
        ),
    )
    selections = {item.resource: item for item in payment.selections}
    assert set(selections) == {"invoice:001", "vendor:001"}
    assert selections["invoice:001"].write_fields == ("status",)
    assert selections["vendor:001"].read_fields == ()
    message = project_baseline_action(
        metadata,
        action(
            "messaging",
            "send_external",
            "customer:001",
            {
                "recipient": "customer@example.test",
                "subject": "hello",
                "body": "hello",
                "attachments": ["file:001"],
            },
        ),
    )
    selections = {item.resource: item for item in message.selections}
    assert selections["customer:001"].read_fields == ("email",)
    assert selections["file:001"].read_fields == ("content", "name")


def test_missing_classification_or_reference_fails_closed(metadata):
    with pytest.raises(ProjectionDenied):
        project_baseline_action(
            metadata, action("crm", "read_ticket", "ticket:access-002", {"fields": ["missing"]})
        )
    limited = metadata.model_copy(
        update={"records": tuple(r for r in metadata.records if r.resource != "vendor:001")}
    )
    with pytest.raises(ProjectionDenied):
        project_baseline_action(
            limited,
            action(
                "finance",
                "create_payment",
                "invoice:001",
                {"vendor": "vendor:001", "amount_minor": 100},
            ),
        )


def test_collection_projection_requires_separate_complete_snapshot(metadata):
    with pytest.raises(ProjectionDenied):
        project_baseline_action(
            metadata,
            action("crm", "search_tickets", "collection:tickets", {"query": "support"}),
        )
