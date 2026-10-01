"""Gateway startup binds trusted state and refuses configuration drift."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.gateway.recovery_state import mark_unknown_in, start_dispatch_in
from least_privilege_agent.gateway.runtime import load_gateway_runtime
from least_privilege_agent.identity.catalog import PrincipalCatalog
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P06-READINESS")


def test_gateway_runtime_starts_from_bound_state_and_rejects_mode_drift(authority, tmp_path):
    _, _, _, bundle, workflows, _, snapshot, _ = authority
    actions = tuple(rule.action for rule in workflows.policy("support_resolution").actions)
    catalog = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_bytes(canonical_bytes(catalog))
    secrets = {}
    for name, value in (("task", b"t" * 32), ("baseline", b"b" * 32), ("gateway", b"g" * 32)):
        path = tmp_path / f"{name}.key"
        path.write_bytes(value)
        path.chmod(0o600)
        secrets[name] = path
    repository = Path(__file__).parents[2]
    config = {
        "control_database_path": str(authority[0].path),
        "business_database_path": str(authority[1].path),
        "principal_catalog_path": str(catalog_path),
        "workflow_catalog_path": str(repository / "config/workflows.yaml"),
        "risk_policy_path": str(repository / "config/risk_policy.yaml"),
        "task_key_path": str(secrets["task"]),
        "baseline_key_path": str(secrets["baseline"]),
        "tool_gateway_key_path": str(secrets["gateway"]),
        "agent_issuer": "test-agent-issuer",
        "task_key_id": "task-key",
        "baseline_key_id": "baseline-key",
        "tool_issuer": "test-service-issuer",
        "tool_subject": "test-gateway",
        "tool_gateway_key_id": "gateway-key",
        "tool_base_url": "http://127.0.0.1:8090",
        "configuration": "TASK_BOUND",
        "operation_timeout_seconds": 20,
        "per_operation_result_bytes": 1000,
    }
    assert snapshot.policy_hash == bundle.task.policy_hash
    config_path = tmp_path / "gateway.json"
    config_path.write_bytes(canonical_bytes(config))
    app, settings = load_gateway_runtime(config_path)
    assert settings.configuration == "TASK_BOUND"
    client = TestClient(app)
    assert client.get("/ready").status_code == 200
    denied = client.post("/v1/actions/execute", content=b"{}")
    assert denied.status_code == 401
    catalog_path.write_text("{}")
    assert client.get("/ready").status_code == 503
    catalog_path.write_bytes(canonical_bytes(catalog))
    assert client.get("/ready").status_code == 200
    config_path.write_bytes(canonical_bytes(config | {"configuration": "BROAD"}))
    with pytest.raises(ValueError, match="active run differs"):
        load_gateway_runtime(config_path)
    token = authority[2].issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admit(authority, token, candidate)
    with authority[0].transaction() as connection:
        start_dispatch_in(connection, candidate.operation_id, now=102)
        mark_unknown_in(connection, candidate.operation_id, now=103)
    assert client.get("/ready").status_code == 503
    authority[1].path.rename(tmp_path / "business-offline.sqlite")
    assert client.get("/ready").status_code == 503
