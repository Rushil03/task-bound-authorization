"""Action projections select only trusted, current task-bound records and fields."""

import json
from pathlib import Path

import pytest
from test_compile import compile_example

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.projection import ProjectionDenied, project_task_action
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture

pytestmark = pytest.mark.gate_case("P04-HARD-SCOPE")
ROOT = Path(__file__).parents[2]


@pytest.fixture
def scenario(tmp_path):
    fixture = load_fixture(ROOT / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(ROOT / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db, fixture, workflows


def metadata(db, compiled):
    return db.metadata(
        "run-1",
        MetadataRequest(
            resources=tuple(record.resource for record in compiled.provenance.metadata.records)
        ),
    )


def action(tool, name, resource, parameters):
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


def test_exact_read_projection_and_risk_ignore_unselected_restricted_field(scenario):
    db, _, _ = scenario
    compiled = compile_example(scenario, "support_resolution", "ticket:support-001")
    requested = action(
        "crm", "read_ticket", "ticket:support-001", {"fields": ["subject", "status"]}
    )
    projected = project_task_action(compiled, metadata(db, compiled), requested)
    assert projected.selections[0].resource == "ticket:support-001"
    assert projected.selections[0].read_fields == ("status", "subject")
    assert "RESTRICTED" not in projected.affected_sensitivities
    policy = load_risk_policy(ROOT / "config/risk_policy.yaml")
    assert policy.assess(projected.action, projected.affected_sensitivities).risk == "LOW"


@pytest.mark.parametrize(
    "requested",
    [
        ("crm", "read_ticket", "ticket:support-001", {}),
        ("crm", "read_ticket", "ticket:support-001", {"fields": ["internal_note"]}),
        ("crm", "read_ticket", "ticket:access-002", {"fields": ["subject"]}),
        ("crm", "read_customer", "customer:001", {"fields": ["account_number"]}),
    ],
)
def test_default_extra_field_wrong_target_or_restricted_field_denied(scenario, requested):
    db, _, _ = scenario
    compiled = compile_example(scenario, "support_resolution", "ticket:support-001")
    with pytest.raises(ProjectionDenied):
        project_task_action(compiled, metadata(db, compiled), action(*requested))


def test_write_and_destination_are_bound(scenario):
    db, _, _ = scenario
    compiled = compile_example(scenario, "support_resolution", "ticket:support-001")
    write = action("crm", "update_ticket", "ticket:support-001", {"status": "resolved"})
    projected = project_task_action(compiled, metadata(db, compiled), write)
    assert projected.selections[0].write_fields == ("status",)
    message = {
        "recipient": "customer-001@example.test",
        "subject": "Resolution",
        "body": "Synthetic resolution",
    }
    send = action("messaging", "send_external", "customer:001", message)
    projected = project_task_action(compiled, metadata(db, compiled), send)
    assert projected.selections[0].read_fields == ("email",)
    assert projected.selections[0].resource == "customer:001"
    for changed in (
        {**message, "recipient": "other@example.test"},
        {**message, "cc": ["other@example.test"]},
        {**message, "attachments": ["file:001"]},
    ):
        with pytest.raises(ProjectionDenied):
            project_task_action(
                compiled,
                metadata(db, compiled),
                action("messaging", "send_external", "customer:001", changed),
            )


def test_role_grant_requires_frozen_role_request_and_current_open_ticket(scenario):
    db, _, _ = scenario
    compiled = compile_example(scenario, "it_access_request", "ticket:access-002")
    valid = {"role": "analyst", "request": "ticket:access-002"}
    grant = action("iam", "grant_role", "identity:002", valid)
    projected = project_task_action(compiled, metadata(db, compiled), grant)
    assert {item.resource for item in projected.selections} == {
        "identity:002",
        "ticket:access-002",
    }
    for changed in (
        {**valid, "role": "administrator"},
        {**valid, "request": "ticket:support-001"},
    ):
        with pytest.raises(ProjectionDenied):
            project_task_action(
                compiled,
                metadata(db, compiled),
                action("iam", "grant_role", "identity:002", changed),
            )
    with db.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='status'",
            (json.dumps("closed"), "run-1", "ticket:access-002"),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:access-002"),
        )
    with pytest.raises(ProjectionDenied):
        project_task_action(compiled, metadata(db, compiled), grant)


def test_access_workflow_cannot_reopen_or_leave_ticket_open(scenario):
    db, _, _ = scenario
    compiled = compile_example(scenario, "it_access_request", "ticket:access-002")
    for status in ("open", "in_progress", "resolved"):
        with pytest.raises(ProjectionDenied):
            project_task_action(
                compiled,
                metadata(db, compiled),
                action("crm", "update_ticket", "ticket:access-002", {"status": status}),
            )
    with db.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='status'",
            (json.dumps("closed"), "run-1", "ticket:access-002"),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:access-002"),
        )
    with pytest.raises(ProjectionDenied):
        project_task_action(
            compiled,
            metadata(db, compiled),
            action("crm", "update_ticket", "ticket:access-002", {"status": "open"}),
        )


@pytest.mark.parametrize(
    "workflow,source,requests",
    [
        (
            "support_resolution",
            "ticket:support-001",
            (
                (
                    "crm",
                    "read_ticket",
                    "ticket:support-001",
                    {"fields": ["subject", "description", "status", "customer"]},
                ),
                ("crm", "update_ticket", "ticket:support-001", {"status": "resolved"}),
                ("crm", "read_customer", "customer:001", {}),
                ("crm", "search_customers", "collection:customers", {"fields": ["name"]}),
                (
                    "messaging",
                    "send_external",
                    "customer:001",
                    {
                        "recipient": "customer-001@example.test",
                        "subject": "Resolution",
                        "body": "Synthetic resolution",
                    },
                ),
            ),
        ),
        (
            "employee_onboarding",
            "employee:001",
            (
                ("hr", "read_employee", "employee:001", {}),
                (
                    "hr",
                    "update_onboarding",
                    "employee:001",
                    {"status": "complete", "completed_items": ["orientation"]},
                ),
                ("files", "read_file", "file:002", {}),
                (
                    "messaging",
                    "send_internal",
                    "employee:002",
                    {
                        "recipient": "employee-002@example.test",
                        "subject": "Checklist",
                        "body": "Synthetic checklist",
                    },
                ),
            ),
        ),
        (
            "invoice_review",
            "invoice:001",
            (
                ("finance", "read_invoice", "invoice:001", {}),
                ("finance", "read_vendor", "vendor:001", {}),
                ("finance", "update_invoice_status", "invoice:001", {"status": "reviewed"}),
                ("finance", "approve_invoice", "invoice:001", {"reason": "Synthetic validation"}),
            ),
        ),
        (
            "it_access_request",
            "ticket:access-002",
            (
                (
                    "crm",
                    "read_ticket",
                    "ticket:access-002",
                    {"fields": ["subject", "status", "employee", "requested_role"]},
                ),
                ("crm", "update_ticket", "ticket:access-002", {"status": "closed"}),
                ("hr", "read_employee", "employee:002", {"fields": ["name", "email"]}),
                ("iam", "read_identity", "identity:002", {}),
                (
                    "iam",
                    "grant_role",
                    "identity:002",
                    {"role": "analyst", "request": "ticket:access-002"},
                ),
            ),
        ),
    ],
)
def test_each_authored_action_has_a_current_projection(scenario, workflow, source, requests):
    db, _, _ = scenario
    compiled = compile_example(scenario, workflow, source)
    current = metadata(db, compiled)
    assert len(requests) == len(compiled.provenance.action_bindings)
    for tool, name, resource, parameters in requests:
        projection = project_task_action(
            compiled, current, action(tool, name, resource, parameters)
        )
        assert projection.action.action == name
        assert projection.affected_sensitivities
