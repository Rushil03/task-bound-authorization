"""Authenticated controller creates durable tasks using the actual tool metadata API."""

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.control import (
    Controller,
    ControllerCredentials,
    ControllerKey,
    create_control_app,
)
from least_privilege_agent.identity.initiation import ScheduledTask
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.auth import Credentials, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture
from least_privilege_agent.tools.service import create_app

pytestmark = pytest.mark.gate_case("P03-TASK-PROVENANCE")

SOURCES = {
    "support_resolution": "ticket:support-001",
    "employee_onboarding": "employee:001",
    "invoice_review": "invoice:001",
    "it_access_request": "ticket:access-002",
}


def controller_token(run_id="run-support_resolution", **changes):
    claims = {
        "iss": "test-controller-issuer",
        "aud": "lpa-controller",
        "sub": "controller-1",
        "run_id": run_id,
        "jti": "test-jti",
        "token_use": "controller",
        "iat": 99,
        "nbf": 99,
        "exp": 200,
    }
    claims.update(changes)
    return jwt.encode(
        claims,
        b"t" * 32,
        algorithm="HS256",
        headers={"kid": "test-controller", "typ": "lpa-controller+jwt"},
    )


@pytest.fixture
def system(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    business = Database(tmp_path / "business.sqlite")
    business.initialize()
    store = ControlStore(tmp_path / "control.sqlite")
    store.initialize()
    users, agents, roles = [], [], []
    all_actions = {}
    for workflow, source in SOURCES.items():
        policy = workflows.policy(workflow)
        role = policy.allowed_start_roles[0]
        actions = tuple(rule.action for rule in policy.actions)
        users.append({"user_id": f"user-{role}", "role": role, "department": role, "active": True})
        agents.append(
            {
                "agent_id": f"agent-{role}",
                "owner_user_id": f"user-{role}",
                "active": True,
                "entitlements": actions,
            }
        )
        roles.append({"role_id": role, "entitlements": actions})
        for action in actions:
            all_actions[action.tool, action.action] = action
        run_id = "run-" + workflow
        business.seed(run_id, fixture)
        run = RunRecord(
            run_id=run_id,
            experiment_id="experiment-1",
            scheduled_cell_id="cell-1",
            trial_attempt_id="attempt-1",
            configuration="TASK_BOUND",
            user_id=f"user-{role}",
            agent_id=f"agent-{role}",
            policy_hash="1" * 64,
            fixture_hash=fixture.fixture_hash,
            active=True,
            run_epoch=0,
        )
        assignment = ScheduledTask(
            assignment_id="assignment-" + workflow,
            run_id=run_id,
            trial_attempt_id="attempt-1",
            user_id=run.user_id,
            agent_id=run.agent_id,
            workflow_id=workflow,
            source_request=source,
            active=True,
        )
        store.register(run, assignment)
    principals = PrincipalCatalog(
        users=tuple(users),
        agents=tuple(agents),
        roles=tuple(roles),
        broad_entitlements=tuple(all_actions.values()),
    )
    tool_credentials = Credentials(
        issuer="test-tool-issuer",
        gateway=ServiceKey("test-gateway", b"g" * 32),
        admin=ServiceKey("test-admin", b"a" * 32),
        clock=lambda: 100,
    )
    engine = Engine(business, cursor_key=b"c" * 32, clock=lambda: 100)
    calls = []
    with TestClient(create_app(engine, tool_credentials)) as tool_client:

        def fetch(run_id, selection):
            calls.append((run_id, selection.resources))
            token = jwt.encode(
                {
                    "iss": "test-tool-issuer",
                    "aud": "lpa-tool",
                    "sub": "test-controller",
                    "run_id": run_id,
                    "jti": "test-jti",
                    "token_use": "service",
                    "iat": 99,
                    "nbf": 99,
                    "exp": 200,
                },
                b"g" * 32,
                algorithm="HS256",
                headers={"kid": "test-gateway", "typ": "lpa-service+jwt"},
            )
            result = tool_client.post(
                "/v1/metadata",
                content=canonical_bytes(selection),
                headers={"authorization": "Bearer " + token, "content-type": "application/json"},
            )
            if result.status_code != 200:
                raise ValueError("trusted metadata is unavailable")
            return parse_wire(MetadataResponse, result.content)

        controller = Controller(
            store=store,
            principals=principals,
            workflows=workflows,
            fetch_metadata=fetch,
            clock=lambda: 100,
            task_id_factory=lambda: "task-" + str(len(calls)),
        )
        credentials = ControllerCredentials(
            issuer="test-controller-issuer",
            key=ControllerKey("test-controller", b"t" * 32),
            clock=lambda: 100,
        )
        with TestClient(create_control_app(controller, credentials)) as client:
            yield client, store, calls


def post(client, workflow, source, *, run_id=None, command_id="command-1", token=None):
    return client.post(
        "/v1/control/tasks",
        content=canonical_bytes(
            {
                "command_id": command_id,
                "workflow_id": workflow,
                "source_request": source,
            }
        ),
        headers={
            "authorization": "Bearer " + (token or controller_token(run_id or "run-" + workflow)),
            "content-type": "application/json",
        },
    )


@pytest.mark.parametrize("workflow,source", list(SOURCES.items()))
def test_all_workflows_create_from_actual_authenticated_metadata(system, workflow, source):
    client, store, calls = system
    created = post(client, workflow, source)
    assert created.status_code == 201, created.text
    result = created.json()
    assert result["run_id"] == "run-" + workflow
    assert result["status"] == "CREATED" and result["expires_at"] == 700
    bundle = store.load(result["task_id"])
    assert bundle.task.source_request == source
    assert bundle.provenance.metadata.run_id == result["run_id"]
    assert bundle.provenance.authenticated_creator == "controller-1"
    assert calls[-1][1] == tuple(record.resource for record in bundle.provenance.metadata.records)
    before = len(calls)
    retried = post(client, workflow, source)
    assert retried.status_code == 201 and retried.json() == result
    assert len(calls) == before


def test_substituted_source_or_conflicting_command_cannot_create_task(system):
    client, store, calls = system
    wrong = post(client, "support_resolution", "ticket:access-002")
    assert wrong.status_code == 409 and not calls
    good = post(client, "support_resolution", SOURCES["support_resolution"])
    assert good.status_code == 201
    conflict = post(client, "support_resolution", "ticket:access-002")
    assert conflict.status_code == 409
    other_command = post(
        client, "support_resolution", SOURCES["support_resolution"], command_id="command-2"
    )
    assert other_command.status_code == 409


def test_controller_auth_precedes_parsing_and_rejects_untrusted_fields(system):
    client, store, calls = system
    no_auth = client.post(
        "/v1/control/tasks", content=b"not-json", headers={"content-type": "application/json"}
    )
    assert no_auth.status_code == 401 and not calls
    bad_token = post(
        client,
        "support_resolution",
        SOURCES["support_resolution"],
        token=controller_token(aud="lpa-tool"),
    )
    assert bad_token.status_code == 401 and not calls
    extra = client.post(
        "/v1/control/tasks",
        content=canonical_bytes(
            {
                "command_id": "command-1",
                "workflow_id": "support_resolution",
                "source_request": SOURCES["support_resolution"],
                "destination": "attacker@example.test",
                "role": "admin",
            }
        ),
        headers={
            "authorization": "Bearer " + controller_token(),
            "content-type": "application/json",
        },
    )
    assert extra.status_code == 422 and not calls
