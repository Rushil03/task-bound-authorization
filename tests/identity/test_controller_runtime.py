"""Controller runtime creates a task through dedicated tool metadata authority."""

import json
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.controller_runtime import load_controller_runtime
from least_privilege_agent.tools.auth import Credentials, ServiceKey
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture
from least_privilege_agent.tools.service import create_app
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup


def test_controller_runtime_creates_and_activates_task_through_metadata_route(authority, tmp_path):
    control, business, _, bundle, workflows, _, snapshot, clock = authority
    run = bundle.provenance.run.model_copy(update={"run_id": "runtime-run"})
    assignment = bundle.provenance.assignment.model_copy(
        update={"run_id": "runtime-run", "assignment_id": "runtime-assignment"}
    )
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    business.seed("runtime-run", fixture)
    control.register(run, assignment)
    actions = tuple(rule.action for rule in workflows.policy("support_resolution").actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    principal_path = tmp_path / "principals.json"
    principal_path.write_bytes(canonical_bytes(principals))
    keys = {}
    for name, value in (
        ("controller", b"c" * 32),
        ("task", b"t" * 32),
        ("baseline", b"b" * 32),
        ("metadata", b"m" * 32),
    ):
        path = tmp_path / f"{name}.key"
        path.write_bytes(value)
        path.chmod(0o600)
        keys[name] = path
    root = Path(__file__).parents[2]
    config_path = tmp_path / "controller.json"
    config_path.write_bytes(
        canonical_bytes(
            {
                "control_database_path": str(control.path),
                "principal_catalog_path": str(principal_path),
                "workflow_catalog_path": str(root / "config/workflows.yaml"),
                "risk_policy_path": str(root / "config/risk_policy.yaml"),
                "controller_key_path": str(keys["controller"]),
                "task_key_path": str(keys["task"]),
                "baseline_key_path": str(keys["baseline"]),
                "metadata_key_path": str(keys["metadata"]),
                "controller_issuer": "runtime-controller-issuer",
                "controller_key_id": "controller-key",
                "agent_issuer": "test-agent-issuer",
                "task_key_id": "task-key",
                "baseline_key_id": "baseline-key",
                "tool_issuer": "test-service-issuer",
                "tool_subject": "runtime-controller",
                "metadata_key_id": "metadata-key",
                "tool_base_url": "http://127.0.0.1:8090",
                "operation_timeout_seconds": 20,
            }
        )
    )
    token = jwt.encode(
        {
            "iss": "runtime-controller-issuer",
            "aud": "lpa-controller",
            "sub": "controller-1",
            "run_id": "runtime-run",
            "jti": "runtime-command-token",
            "token_use": "controller",
            "iat": 100,
            "nbf": 100,
            "exp": 130,
        },
        b"c" * 32,
        algorithm="HS256",
        headers={"kid": "controller-key", "typ": "lpa-controller+jwt"},
    )
    assert snapshot.policy_hash == run.policy_hash
    with TestClient(
        create_app(
            Engine(business, cursor_key=b"z" * 32, clock=lambda: clock[0]),
            Credentials(
                issuer="test-service-issuer",
                gateway=ServiceKey("gateway-key", b"g" * 32),
                metadata=ServiceKey("metadata-key", b"m" * 32),
                admin=ServiceKey("admin-key", b"a" * 32),
                clock=lambda: clock[0],
            ),
        )
    ) as tool_client:
        app, settings = load_controller_runtime(
            config_path, client=tool_client, clock=lambda: clock[0]
        )
        assert settings.host == "127.0.0.1"
        with TestClient(app) as controller:
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            result = controller.post(
                "/v1/control/tasks",
                headers=headers,
                content=canonical_bytes(
                    {
                        "schema_version": 1,
                        "command_id": "runtime-create",
                        "workflow_id": "support_resolution",
                        "source_request": "ticket:support-001",
                    }
                ),
            )
            assert result.status_code == 201, result.text
            task_id = result.json()["task_id"]
            activated = controller.post(
                f"/v1/control/tasks/{task_id}/transition",
                headers=headers,
                content=canonical_bytes(
                    {
                        "command_id": "runtime-activate",
                        "task_id": task_id,
                        "target": "ACTIVE",
                        "expected_revision": 0,
                        "expected_epoch": 0,
                    }
                ),
            )
            assert activated.status_code == 200, activated.text
            issued = controller.post(
                "/v1/control/credentials/task",
                headers=headers,
                content=canonical_bytes({"schema_version": 1, "task_id": task_id}),
            )
            assert issued.status_code == 200, issued.text
    assert result.status_code == 201, result.text
    assert result.json()["status"] == "CREATED"
    stored = control.load(task_id)
    assert stored.task.run_id == "runtime-run"
    assert authority[2].authenticate_task(issued.json()["token"]).task_id == task_id
    config = json.loads(config_path.read_bytes())
    config_path.write_bytes(canonical_bytes(config | {"operation_timeout_seconds": 21}))
    with pytest.raises(ValueError, match="policy snapshot"):
        load_controller_runtime(config_path, client=tool_client, clock=lambda: clock[0])
