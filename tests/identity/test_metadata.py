"""Scope facts come from the authenticated tool state, not task/prompt fields."""

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.tools.auth import Credentials, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import Fixture, load_fixture
from least_privilege_agent.tools.service import create_app

pytestmark = pytest.mark.gate_case("P03-METADATA")


@pytest.fixture
def setup(tmp_path):
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    db = Database(tmp_path / "test-business.sqlite")
    db.initialize()
    db.seed("test-run", fixture)

    def clock():
        return 100

    credentials = Credentials(
        issuer="test-issuer",
        gateway=ServiceKey("test-gateway", b"g" * 32),
        metadata=ServiceKey("test-metadata", b"m" * 32),
        admin=ServiceKey("test-admin", b"a" * 32),
        clock=clock,
    )
    engine = Engine(db, cursor_key=b"c" * 32, clock=clock)
    with TestClient(create_app(engine, credentials)) as client:
        yield client, db, fixture


def bearer(*, audience="lpa-metadata", run_id="test-run", exp=200):
    key_id, key = ("test-metadata", b"m" * 32)
    if audience == "lpa-tool":
        key_id, key = ("test-gateway", b"g" * 32)
    if audience == "lpa-fixture-admin":
        key_id, key = ("test-admin", b"a" * 32)
    return jwt.encode(
        {
            "iss": "test-issuer",
            "aud": audience,
            "sub": "test-controller",
            "run_id": run_id,
            "jti": "test-token",
            "token_use": "service",
            "iat": 99,
            "nbf": 99,
            "exp": exp,
        },
        key,
        algorithm="HS256",
        headers={"kid": key_id, "typ": "lpa-service+jwt"},
    )


def query(client, selection, *, token=None):
    return client.post(
        "/v1/metadata",
        content=canonical_bytes(selection),
        headers={
            "authorization": "Bearer " + (token or bearer()),
            "content-type": "application/json",
        },
    )


def test_actual_api_returns_only_selected_trusted_scope_facts(setup):
    client, db, fixture = setup
    selected = (
        "ticket:support-001",
        "customer:001",
        "employee:001",
        "employee:002",
        "file:002",
        "identity:001",
    )
    result = query(client, MetadataRequest(resources=selected))
    assert result.status_code == 200, result.text
    response = parse_wire(MetadataResponse, result.content)
    assert response.run_id == "test-run" and response.fixture_hash == fixture.fixture_hash
    assert tuple(r.resource for r in response.records) == selected
    ticket, customer, employee, manager, policy, identity = response.records
    assert ticket.facts.customer == customer.resource and ticket.facts.status == "open"
    assert customer.facts.contact_email == "customer-001@example.test"
    assert employee.facts.manager == manager.resource
    assert employee.facts.policy_file == policy.resource
    assert employee.facts.identity == identity.resource
    assert identity.facts.employee == employee.resource
    assert set(employee.relationships) == {manager.resource, policy.resource, identity.resource}
    assert employee.facts.status == "pending"
    assert manager.facts.contact_email == "employee-002@example.test"
    assert policy.kind == "file" and policy.facts.contact_email is None
    assert all(r.version == 1 and r.relationship_version == 1 for r in response.records)
    assert result.headers["cache-control"] == "no-store"
    raw = result.content.decode()
    for withheld in (
        "SYNTHETIC-RESTRICTED",
        "SYNTHETIC-ACCOUNT",
        "SYNTHETIC-FILE",
        "bank_reference",
    ):
        assert withheld not in raw


@pytest.mark.parametrize(
    "selection", [["collection:customers"], ["ticket:missing"], ["employee:001", "employee:001"]]
)
def test_selection_rejects_collection_unknown_and_duplicates_without_extra_reads(setup, selection):
    client, db, _ = setup
    before = db.snapshot_hash("test-run")
    result = query(client, {"schema_version": 1, "resources": selection})
    assert result.status_code in (409, 422)
    assert db.snapshot_hash("test-run") == before


@pytest.mark.parametrize(
    "token,status",
    [
        (None, 401),
        (bearer(audience="lpa-fixture-admin"), 401),
        (bearer(run_id="other-run"), 404),
        (bearer(exp=100), 401),
    ],
    ids=("missing", "admin", "other-run", "expired"),
)
def test_metadata_requires_current_metadata_credential_and_run(setup, token, status):
    client, db, _ = setup
    before = db.snapshot_hash("test-run")
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["authorization"] = "Bearer " + token
    result = client.post(
        "/v1/metadata",
        content=canonical_bytes(MetadataRequest(resources=("employee:001",))),
        headers=headers,
    )
    assert result.status_code == status
    assert db.snapshot_hash("test-run") == before


def test_general_gateway_credential_cannot_read_scope_metadata(setup):
    client, _, _ = setup
    result = query(
        client,
        MetadataRequest(resources=("employee:001",)),
        token=bearer(audience="lpa-tool"),
    )
    assert result.status_code == 401


def test_stopped_run_cannot_supply_new_task_facts(setup):
    client, db, fixture = setup
    from least_privilege_agent.tools.admin import Administration, StopRequest

    Administration(db, clock=lambda: 100).stop(
        "test-run", StopRequest(fixture_hash=fixture.fixture_hash)
    )
    assert query(client, MetadataRequest(resources=("employee:001",))).status_code == 409


@pytest.mark.parametrize(
    "tampering",
    ["wrong-kind", "self", "dangling", "missing-edge", "wrong-policy", "wrong-identity"],
)
def test_fixture_refuses_ambiguous_manager_or_policy_relationship(tampering, setup):
    _, _, fixture = setup
    value = fixture.model_dump(mode="json")
    employee = next(r for r in value["resources"] if r["resource"] == "employee:001")
    if tampering == "wrong-kind":
        employee["manager"] = "customer:001"
    elif tampering == "self":
        employee["manager"] = "employee:001"
    elif tampering == "dangling":
        employee["manager"] = "employee:missing"
        employee["relationships"] = ["employee:missing", "file:002"]
    elif tampering == "missing-edge":
        employee["relationships"] = ["file:002"]
    elif tampering == "wrong-policy":
        employee["policy_file"] = "employee:002"
    else:
        employee["identity"] = "identity:002"
        employee["relationships"] = ["employee:002", "file:002", "identity:002"]
    with pytest.raises(ValidationError):
        Fixture.model_validate_json(canonical_bytes(value), strict=True)
