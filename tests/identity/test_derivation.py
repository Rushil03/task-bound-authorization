"""Trusted link derivation must use one complete final metadata snapshot."""

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.contracts.protocol import TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.derivation import (
    ScopeDerivationError,
    required_links,
    resolve_links,
    validate_links,
)
from least_privilege_agent.tools.auth import Credentials, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture
from least_privilege_agent.tools.service import create_app

pytestmark = pytest.mark.gate_case("P03-TASK-PROVENANCE")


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


@pytest.mark.parametrize(
    "workflow,source",
    [
        ("support_resolution", "ticket:support-001"),
        ("employee_onboarding", "employee:001"),
        ("invoice_review", "invoice:001"),
        ("it_access_request", "ticket:access-002"),
    ],
)
def test_resolver_uses_authenticated_actual_metadata_route(db, workflow, source):
    credentials = Credentials(
        issuer="test-issuer",
        gateway=ServiceKey("test-gateway", b"g" * 32),
        metadata=ServiceKey("test-metadata", b"m" * 32),
        admin=ServiceKey("test-admin", b"a" * 32),
        clock=lambda: 100,
    )
    token = jwt.encode(
        {
            "iss": "test-issuer",
            "aud": "lpa-metadata",
            "sub": "test-controller",
            "run_id": "test-run",
            "jti": "test-token",
            "token_use": "service",
            "iat": 99,
            "nbf": 99,
            "exp": 200,
        },
        b"m" * 32,
        algorithm="HS256",
        headers={"kid": "test-metadata", "typ": "lpa-service+jwt"},
    )
    engine = Engine(db, cursor_key=b"c" * 32, clock=lambda: 100)
    selections = []
    with TestClient(create_app(engine, credentials)) as client:

        def fetch(selection):
            selections.append(selection.resources)
            result = client.post(
                "/v1/metadata",
                content=canonical_bytes(selection),
                headers={"authorization": "Bearer " + token, "content-type": "application/json"},
            )
            assert result.status_code == 200, result.text
            return parse_wire(MetadataResponse, result.content)

        resolved = resolve_links(request(workflow, source), fetch)
    assert resolved.records[0].resource == source
    assert len(selections) == (3 if workflow == "it_access_request" else 2)
    assert selections[-1] == tuple(r.resource for r in resolved.records)
