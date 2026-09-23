"""Mutable task and run state, separate from immutable authority provenance."""

from typing import Literal

from least_privilege_agent.contracts.base import Count, Epoch, Identifier, StrictModel, TaskStatus

type TaskTarget = Literal["ACTIVE", "COMPLETED", "REVOKED", "EXPIRED"]


class LifecycleDenied(ValueError):
    """The requested state change is stale or outside the lifecycle graph."""


class TaskLifecycle(StrictModel):
    task_id: Identifier
    run_id: Identifier
    status: TaskStatus
    revision: Count
    revocation_epoch: Count
    updated_at: Epoch


class RunLifecycle(StrictModel):
    run_id: Identifier
    active: bool
    revision: Count
    run_epoch: Count
    updated_at: Epoch


class TaskTransition(StrictModel):
    command_id: Identifier
    task_id: Identifier
    target: TaskTarget
    expected_revision: Count
    expected_epoch: Count


class RunStop(StrictModel):
    command_id: Identifier
    run_id: Identifier
    expected_revision: Count
    expected_epoch: Count


def transition_task(
    current: TaskLifecycle,
    target: TaskTarget,
    *,
    now: int,
    created_at: int,
    expires_at: int,
    run_active: bool,
) -> TaskLifecycle:
    if now < created_at or now < current.updated_at:
        raise LifecycleDenied("trusted clock moved before task state")
    if current.status in ("COMPLETED", "REVOKED", "EXPIRED"):
        raise LifecycleDenied("terminal task cannot transition")
    allowed = {
        "CREATED": {"ACTIVE", "REVOKED", "EXPIRED"},
        "ACTIVE": {"COMPLETED", "REVOKED", "EXPIRED"},
    }
    if target not in allowed[current.status]:
        raise LifecycleDenied("task transition is not allowed")
    if target == "EXPIRED":
        if now < expires_at:
            raise LifecycleDenied("task has not expired")
    elif target != "REVOKED" and (now >= expires_at or not run_active):
        raise LifecycleDenied("task or run no longer active")
    return TaskLifecycle(
        task_id=current.task_id,
        run_id=current.run_id,
        status=target,
        revision=current.revision + 1,
        revocation_epoch=current.revocation_epoch + int(target != "ACTIVE"),
        updated_at=now,
    )
