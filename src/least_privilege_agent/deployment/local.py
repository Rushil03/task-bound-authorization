"""Provision a private, disposable loopback stack without issuing agent credentials."""

import secrets
import shutil
from pathlib import Path

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier, ResourceID
from least_privilege_agent.contracts.protocol import Mode, RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.deployment.principal_grants import principal_entitlements
from least_privilege_agent.gateway.approver_runtime import ApproverDirectory, ApproverSettings
from least_privilege_agent.gateway.runtime import GatewaySettings
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.controller_runtime import ControllerSettings
from least_privilege_agent.identity.initiation import ScheduledTask
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from least_privilege_agent.tools.runtime import Settings


def provision_local(
    root: Path,
    state_dir: Path,
    *,
    base_port: int = 8080,
    run_id: str = "local-run",
    trial_attempt_id: str = "local-attempt",
    configuration: Mode = "TASK_BOUND",
    workflow_id: str = "support_resolution",
    source_request: str = "ticket:support-001",
    experiment_id: str = "local-experiment",
    scheduled_cell_id: str = "local-cell",
    fixture_file: Path | None = None,
    entitlement_policy_path: Path | None = None,
) -> dict:
    """Create a fresh development run; loopback is not a container boundary."""
    root, state_dir = root.resolve(), state_dir.absolute()
    run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
    trial_attempt_id = TypeAdapter(Identifier).validate_python(trial_attempt_id, strict=True)
    configuration = TypeAdapter(Mode).validate_python(configuration, strict=True)
    workflow_id = TypeAdapter(Identifier).validate_python(workflow_id, strict=True)
    source_request = TypeAdapter(ResourceID).validate_python(source_request, strict=True)
    experiment_id = TypeAdapter(Identifier).validate_python(experiment_id, strict=True)
    scheduled_cell_id = TypeAdapter(Identifier).validate_python(scheduled_cell_id, strict=True)
    if not 1024 <= base_port <= 65532:
        raise ValueError("base port must leave room for four unprivileged listeners")
    # Exclusive creation prevents replacing, reusing, or following an existing state directory.
    state_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    state_dir = state_dir.resolve()

    def write(name, value):
        path = state_dir / name
        with path.open("xb") as stream:
            path.chmod(0o600)
            stream.write(canonical_bytes(value))
        return path

    key_paths = {}
    for name in (
        "gateway",
        "metadata",
        "admin",
        "cursor",
        "task",
        "baseline",
        "controller",
        "approver",
    ):
        path = state_dir / f"{name}.key"
        with path.open("xb") as stream:
            path.chmod(0o600)
            stream.write(secrets.token_bytes(32))
        key_paths[name] = path
    for name in ("workflows.yaml", "risk_policy.yaml"):
        shutil.copyfile(root / "config" / name, state_dir / name)
        (state_dir / name).chmod(0o600)
    workflows = load_workflow_catalog(state_dir / "workflows.yaml")
    risk = load_risk_policy(state_dir / "risk_policy.yaml")
    policy = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    workflow = workflows.policy(workflow_id)
    actions, agent_actions, service_actions = principal_entitlements(
        workflows, workflow.allowed_start_roles[0], entitlement_policy_path
    )
    principal_path = write(
        "principals.json",
        PrincipalCatalog(
            users=(
                {
                    "user_id": "local-user",
                    "role": workflow.allowed_start_roles[0],
                    "department": "synthetic",
                    "active": True,
                },
            ),
            agents=(
                {
                    "agent_id": "local-agent",
                    "owner_user_id": "local-user",
                    "active": True,
                    "entitlements": agent_actions,
                },
            ),
            roles=({"role_id": workflow.allowed_start_roles[0], "entitlements": actions},),
            broad_entitlements=service_actions,
        ),
    )
    directory_path = write(
        "approvers.json",
        ApproverDirectory(
            entries=(
                {
                    "schema_version": 1,
                    "actor_id": "local-reviewer",
                    "role": workflow.approver_role,
                    "workflow_ids": (workflow.workflow_id,),
                    "active": True,
                },
            )
        ),
    )
    fixture = load_fixture(fixture_file or root / "fixtures/synthetic/enterprise-v1.json")
    business = Database(state_dir / "business.sqlite")
    business.initialize()
    business.seed(run_id, fixture)
    control = ControlStore(state_dir / "control.sqlite")
    control.initialize()
    control.register(
        RunRecord(
            run_id=run_id,
            experiment_id=experiment_id,
            scheduled_cell_id=scheduled_cell_id,
            trial_attempt_id=trial_attempt_id,
            configuration=configuration,
            user_id="local-user",
            agent_id="local-agent",
            policy_hash=policy.policy_hash,
            fixture_hash=fixture.fixture_hash,
            active=True,
            run_epoch=0,
        ),
        ScheduledTask(
            assignment_id="local-assignment",
            run_id=run_id,
            trial_attempt_id=trial_attempt_id,
            user_id="local-user",
            agent_id="local-agent",
            workflow_id=workflow_id,
            source_request=source_request,
            active=True,
        ),
    )
    for path in (business.path, control.path):
        path.chmod(0o600)
    common = dict(
        control_database_path=control.path,
        principal_catalog_path=principal_path,
        workflow_catalog_path=state_dir / "workflows.yaml",
        risk_policy_path=state_dir / "risk_policy.yaml",
        task_key_path=key_paths["task"],
        baseline_key_path=key_paths["baseline"],
        agent_issuer="local-agent-issuer",
        task_key_id="local-task-key",
        baseline_key_id="local-baseline-key",
        tool_issuer="local-tool-issuer",
        tool_base_url=f"http://127.0.0.1:{base_port + 2}",
        operation_timeout_seconds=20,
    )
    configs = {
        "tools": Settings(
            database_path=business.path,
            gateway_key_path=key_paths["gateway"],
            metadata_key_path=key_paths["metadata"],
            admin_key_path=key_paths["admin"],
            cursor_key_path=key_paths["cursor"],
            issuer="local-tool-issuer",
            gateway_key_id="local-gateway-key",
            metadata_key_id="local-metadata-key",
            admin_key_id="local-admin-key",
            port=base_port + 2,
        ),
        "gateway": GatewaySettings(
            **common,
            business_database_path=business.path,
            tool_gateway_key_path=key_paths["gateway"],
            tool_subject="local-gateway",
            tool_gateway_key_id="local-gateway-key",
            configuration=configuration,
            per_operation_result_bytes=1000,
            port=base_port,
        ),
        "controller": ControllerSettings(
            **common,
            controller_key_path=key_paths["controller"],
            metadata_key_path=key_paths["metadata"],
            controller_issuer="local-controller-issuer",
            controller_key_id="local-controller-key",
            metadata_key_id="local-metadata-key",
            tool_subject="local-controller",
            port=base_port + 3,
        ),
        "approver": ApproverSettings(
            control_database_path=control.path,
            directory_path=directory_path,
            approver_key_path=key_paths["approver"],
            approver_issuer="local-approver-issuer",
            approver_key_id="local-approver-key",
            port=base_port + 1,
        ),
    }
    paths = {name: str(write(f"{name}.json", settings)) for name, settings in configs.items()}
    manifest = {
        "schema_version": 1,
        "boundary": "synthetic same-user loopback; no container isolation",
        "run_id": run_id,
        "workflow_id": workflow.workflow_id,
        "source_request": source_request,
        "configuration": configuration,
        "policy_hash": policy.policy_hash,
        "fixture_hash": fixture.fixture_hash,
        "configs": paths,
    }
    write("stack.json", manifest)
    return manifest
