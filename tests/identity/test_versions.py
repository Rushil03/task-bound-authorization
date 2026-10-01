"""Current P02 metadata can advance without widening a frozen task."""

import json
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from test_compile import compile_example

from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.contracts.protocol import OperationIntent
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.versions import ScopeChanged, current_scope, refresh_scope
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.auth import Credentials, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture
from least_privilege_agent.tools.service import create_app

pytestmark = pytest.mark.gate_case("P03-VERSIONS")


@pytest.fixture
def compiled_setup(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db, fixture, workflows


def fresh(db, compiled):
    selected = tuple(record.resource for record in compiled.provenance.metadata.records)
    return db.metadata("run-1", MetadataRequest(resources=selected))


def test_status_write_advances_proposal_version_without_expanding_scope(compiled_setup):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "support_resolution", "ticket:support-001")
    before = current_scope(compiled, fresh(db, compiled))
    with db.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field=?",
            (json.dumps("resolved"), "run-1", "ticket:support-001", "status"),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:support-001"),
        )
    after = current_scope(compiled, fresh(db, compiled))
    assert after.scope_fingerprint == before.scope_fingerprint
    assert after.versions[0].version == before.versions[0].version + 1
    assert after.versions[1:] == before.versions[1:]


def test_metadata_refresh_can_share_a_business_transaction(compiled_setup):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "support_resolution", "ticket:support-001")
    selection = MetadataRequest(
        resources=tuple(record.resource for record in compiled.provenance.metadata.records)
    )
    before = db.metadata("run-1", selection)
    with db.connect() as connection, pytest.raises(ValueError):
        db.metadata_in(connection, "run-1", selection)

    class Rollback(Exception):
        pass

    with pytest.raises(Rollback), db.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='status'",
            (json.dumps("resolved"), "run-1", "ticket:support-001"),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:support-001"),
        )
        refreshed = current_scope(compiled, db.metadata_in(connection, "run-1", selection))
        assert refreshed.versions[0].version == before.records[0].version + 1
        raise Rollback
    assert db.metadata("run-1", selection) == before


@pytest.mark.parametrize("change", ["owner", "sensitivity", "recipient", "relationship"])
def test_relevant_scope_change_fails_closed(compiled_setup, change):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "support_resolution", "ticket:support-001")
    resource = "customer:001" if change == "recipient" else "ticket:support-001"
    with db.transaction() as connection:
        if change == "recipient":
            connection.execute(
                "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='email'",
                (json.dumps("other@example.test"), "run-1", resource),
            )
        else:
            row = connection.execute(
                "SELECT metadata FROM resources WHERE run_id=? AND resource=?",
                ("run-1", resource),
            ).fetchone()
            metadata = json.loads(row[0])
            if change == "owner":
                metadata["owner"] = "other-owner"
            elif change == "sensitivity":
                metadata["sensitivity"] = "RESTRICTED"
            else:
                metadata["relationship_version"] += 1
            connection.execute(
                "UPDATE resources SET metadata=?,version=version+1 WHERE run_id=? AND resource=?",
                (json.dumps(metadata), "run-1", resource),
            )
        if change == "recipient":
            connection.execute(
                "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
                ("run-1", resource),
            )
    with pytest.raises(ScopeChanged):
        current_scope(compiled, fresh(db, compiled))


def test_wrong_run_or_stale_version_fails_closed(compiled_setup):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "support_resolution", "ticket:support-001")
    current = fresh(db, compiled)
    with pytest.raises(ScopeChanged):
        current_scope(compiled, current.model_copy(update={"run_id": "other-run"}))
    stale = current.records[0].model_copy(update={"version": 0})
    with pytest.raises(ScopeChanged):
        current_scope(
            compiled, current.model_copy(update={"records": (stale, *current.records[1:])})
        )


def test_refresh_uses_authenticated_p02_metadata_route(compiled_setup):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "support_resolution", "ticket:support-001")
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
            "run_id": "run-1",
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

        result = refresh_scope(compiled, fetch)
    assert selections == [tuple(r.resource for r in compiled.provenance.metadata.records)]
    assert result.run_id == compiled.task.run_id
    assert result.task_id == compiled.task.task_id


def test_committed_access_workflow_writes_use_fresh_versions(compiled_setup):
    db, _, _ = compiled_setup
    compiled = compile_example(compiled_setup, "it_access_request", "ticket:access-002")
    task = compiled.task

    def fetch(selection):
        return db.metadata("run-1", selection)

    engine = Engine(db, cursor_key=b"test-only-key-32-bytes-long-000000", clock=lambda: 100)
    original = refresh_scope(compiled, fetch)

    for index, (name, parameters) in enumerate(
        (
            ("grant_role", {"role": "analyst", "request": "ticket:access-002"}),
            ("update_ticket", {"status": "closed"}),
        )
    ):
        binding = next(
            item for item in compiled.provenance.action_bindings if item.action.action == name
        )
        selections = {
            binding.resource: {
                "resource": binding.resource,
                "read_fields": list(binding.returned_fields),
                "write_fields": list(binding.writable_fields),
            }
        }
        for read in binding.integrity_reads:
            selection = selections.setdefault(
                read.resource,
                {"resource": read.resource, "read_fields": [], "write_fields": []},
            )
            selection["read_fields"] = sorted(set(selection["read_fields"]) | set(read.fields))
        versions = {item.resource: item.version for item in refresh_scope(compiled, fetch).versions}
        intent = parse_wire(
            OperationIntent,
            canonical_bytes(
                {
                    "proposal": {
                        "operation_id": f"op-{index}",
                        "idempotency_key": f"op-{index}",
                        "created_at": 100,
                        "action": {
                            "tool": binding.action.tool,
                            "action": name,
                            "resource": binding.resource,
                            "parameters": parameters,
                        },
                        "authority": {
                            "run_id": "run-1",
                            "user_id": task.user_id,
                            "agent_id": task.agent_id,
                            "task_id": task.task_id,
                            "workflow_id": task.workflow_id,
                            "policy_hash": task.policy_hash,
                            "configuration": task.configuration,
                            "principal_epoch": 0,
                            "task_epoch": 0,
                        },
                        "preconditions": [
                            {"resource": resource, "version": versions[resource]}
                            for resource in selections
                        ],
                        "constraints": {
                            "resources": list(selections.values()),
                            "destinations": [],
                            "role": parameters.get("role"),
                            "max_result_bytes": 4096,
                        },
                    },
                    "decision_id": "test-decision",
                    "approval_id": None,
                    "admitted_at": 100,
                    "operation_timeout": 20,
                    "task_expires_at": task.expires_at,
                    "execution_deadline": 120,
                    "reservation": {
                        "records": list(selections),
                        "returned_bytes": 4096,
                        "mutations": 1,
                        "messages": 0,
                    },
                }
            ),
        )
        receipt = engine.execute(intent)
        assert receipt.reason == "executed"
        assert refresh_scope(compiled, fetch).scope_fingerprint == original.scope_fingerprint

    current = {item.resource: item.version for item in refresh_scope(compiled, fetch).versions}
    assert current["identity:002"] == 2
    assert current["ticket:access-002"] == 2
