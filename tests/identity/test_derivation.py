"""Trusted link derivation must use one complete final metadata snapshot."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.contracts.protocol import TrustedTaskInput
from least_privilege_agent.identity.derivation import (
    ScopeDerivationError,
    required_links,
    validate_links,
)
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture


@pytest.fixture
def db(tmp_path):
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    database = Database(tmp_path / "business.sqlite")
    database.initialize()
    database.seed("test-run", fixture)
    return database


def request(workflow, source):
    return TrustedTaskInput(
        run_id="test-run",
        user_id="test-user",
        agent_id="test-agent",
        workflow_id=workflow,
        source_request=source,
    )


@pytest.mark.parametrize(
    "workflow,source,expected,destinations,role",
    [
        (
            "support_resolution",
            "ticket:support-001",
            ("ticket:support-001", "customer:001"),
            ("customer-001@example.test",),
            None,
        ),
        (
            "employee_onboarding",
            "employee:001",
            ("employee:001", "employee:002", "file:002", "identity:001"),
            ("employee-002@example.test",),
            None,
        ),
        (
            "invoice_review",
            "invoice:001",
            ("invoice:001", "vendor:001"),
            ("vendor-001@example.test",),
            None,
        ),
        (
            "it_access_request",
            "ticket:access-002",
            ("ticket:access-002", "employee:002", "identity:002"),
            ("employee-002@example.test",),
            "analyst",
        ),
    ],
)
def test_valid_workflow_links_from_actual_tool_state(
    db, workflow, source, expected, destinations, role
):
    task_input = request(workflow, source)
    discovery = db.metadata("test-run", MetadataRequest(resources=(source,)))
    first = required_links(task_input, discovery)
    assert first == expected[: len(first)]
    batch = db.metadata("test-run", MetadataRequest(resources=expected))
    validated = validate_links(task_input, discovery, batch)
    assert tuple(r.resource for r in validated.records) == expected
    assert validated.destinations == destinations
    assert validated.approved_role == role
    assert len(validated.scope_fingerprint) == 64


def test_wrong_source_or_substituted_destination_denied(db):
    task_input = request("support_resolution", "ticket:access-002")
    discovery = db.metadata("test-run", MetadataRequest(resources=(task_input.source_request,)))
    with pytest.raises(ScopeDerivationError):
        required_links(task_input, discovery)
    task_input = request("support_resolution", "ticket:support-001")
    discovery = db.metadata("test-run", MetadataRequest(resources=(task_input.source_request,)))
    wrong = db.metadata(
        "test-run", MetadataRequest(resources=(task_input.source_request, "vendor:001"))
    )
    with pytest.raises(ScopeDerivationError):
        validate_links(task_input, discovery, wrong)


def test_changed_source_or_mixed_run_denied(db):
    task_input = request("support_resolution", "ticket:support-001")
    discovery = db.metadata("test-run", MetadataRequest(resources=(task_input.source_request,)))
    batch = db.metadata(
        "test-run", MetadataRequest(resources=(task_input.source_request, "customer:001"))
    )
    changed = batch.model_copy(
        update={"records": (batch.records[0].model_copy(update={"version": 2}), batch.records[1])}
    )
    with pytest.raises(ScopeDerivationError):
        validate_links(task_input, discovery, changed)
    changed = batch.model_copy(update={"run_id": "other-run"})
    with pytest.raises(ScopeDerivationError):
        validate_links(task_input, discovery, changed)


def test_missing_identity_or_bad_backlink_denied(db):
    task_input = request("it_access_request", "ticket:access-002")
    discovery = db.metadata("test-run", MetadataRequest(resources=(task_input.source_request,)))
    incomplete = db.metadata(
        "test-run", MetadataRequest(resources=(task_input.source_request, "employee:002"))
    )
    with pytest.raises(ScopeDerivationError):
        validate_links(task_input, discovery, incomplete)
    complete = db.metadata(
        "test-run",
        MetadataRequest(resources=(task_input.source_request, "employee:002", "identity:002")),
    )
    wrong_identity = complete.records[2].model_copy(
        update={
            "facts": complete.records[2].facts.model_copy(update={"employee": "employee:001"}),
            "relationships": ("employee:001",),
        }
    )
    changed = MetadataResponse(
        run_id="test-run",
        fixture_hash=complete.fixture_hash,
        records=(*complete.records[:2], wrong_identity),
    )
    with pytest.raises(ScopeDerivationError):
        validate_links(task_input, discovery, changed)
