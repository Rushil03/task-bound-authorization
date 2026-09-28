"""Bind a run to the complete authored gateway policy snapshot."""

from typing import Annotated

from pydantic import Field

from least_privilege_agent.contracts.base import Digest, VersionedModel
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.workflows import WorkflowCatalog
from least_privilege_agent.policy.risk import RiskPolicy


class PolicyDrift(ValueError):
    """The current policy does not match the run's frozen policy identity."""


class GatewayPolicySnapshot(VersionedModel):
    workflow_catalog_hash: Digest
    risk_policy_hash: Digest
    operation_timeout_seconds: Annotated[int, Field(ge=1, le=300)]
    approval_timeout_seconds: Annotated[int, Field(ge=1, le=3600)] = 300
    max_pending_challenges: Annotated[int, Field(ge=1, le=32)] = 8

    @property
    def policy_hash(self) -> Digest:
        return digest(self)


def snapshot_policy(
    workflows: WorkflowCatalog,
    risk: RiskPolicy,
    *,
    operation_timeout_seconds: int,
    approval_timeout_seconds: int = 300,
    max_pending_challenges: int = 8,
) -> GatewayPolicySnapshot:
    """Derive a stable run policy identity from validated authored inputs."""
    workflows = parse_wire(WorkflowCatalog, canonical_bytes(workflows))
    risk = parse_wire(RiskPolicy, canonical_bytes(risk))
    return GatewayPolicySnapshot(
        workflow_catalog_hash=workflows.catalog_hash,
        risk_policy_hash=risk.policy_hash,
        operation_timeout_seconds=operation_timeout_seconds,
        approval_timeout_seconds=approval_timeout_seconds,
        max_pending_challenges=max_pending_challenges,
    )


def verify_task_policy(
    bundle: CompiledTask,
    snapshot: GatewayPolicySnapshot,
    workflows: WorkflowCatalog,
    risk: RiskPolicy,
) -> None:
    """Require current files, frozen task policy, and run hash to agree."""
    try:
        bundle = parse_wire(CompiledTask, canonical_bytes(bundle))
        snapshot = parse_wire(GatewayPolicySnapshot, canonical_bytes(snapshot))
        current = snapshot_policy(
            workflows,
            risk,
            operation_timeout_seconds=snapshot.operation_timeout_seconds,
            approval_timeout_seconds=snapshot.approval_timeout_seconds,
            max_pending_challenges=snapshot.max_pending_challenges,
        )
        if (
            current != snapshot
            or bundle.task.policy_hash != snapshot.policy_hash
            or bundle.provenance.run.policy_hash != snapshot.policy_hash
            or bundle.provenance.workflow_catalog_hash != snapshot.workflow_catalog_hash
            or bundle.provenance.workflow_policy != workflows.policy(bundle.task.workflow_id)
        ):
            raise PolicyDrift("task or current authored policy differs from run snapshot")
    except ValueError as error:
        raise PolicyDrift("task or current authored policy is invalid") from error


def verify_run_policy(
    run: RunRecord,
    snapshot: GatewayPolicySnapshot,
    workflows: WorkflowCatalog,
    risk: RiskPolicy,
) -> None:
    """Verify shared policy identity without applying task-specific authorization."""
    try:
        run = parse_wire(RunRecord, canonical_bytes(run))
        snapshot = parse_wire(GatewayPolicySnapshot, canonical_bytes(snapshot))
        current = snapshot_policy(
            workflows,
            risk,
            operation_timeout_seconds=snapshot.operation_timeout_seconds,
            approval_timeout_seconds=snapshot.approval_timeout_seconds,
            max_pending_challenges=snapshot.max_pending_challenges,
        )
        if current != snapshot or run.policy_hash != snapshot.policy_hash:
            raise PolicyDrift("run or current policy differs from snapshot")
    except ValueError as error:
        raise PolicyDrift("run or current authored policy is invalid") from error
