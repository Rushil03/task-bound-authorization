"""Task lifecycle transitions preserve terminal authority boundaries."""

import pytest

from least_privilege_agent.identity.lifecycle import (
    LifecycleDenied,
    TaskLifecycle,
    transition_task,
)


def initial():
    return TaskLifecycle(
        task_id="task-1",
        run_id="run-1",
        status="CREATED",
        revision=0,
        revocation_epoch=0,
        updated_at=100,
    )


def test_created_active_completed_transition_advances_revision_and_epoch():
    active = transition_task(
        initial(), "ACTIVE", now=101, created_at=100, expires_at=200, run_active=True
    )
    assert (active.status, active.revision, active.revocation_epoch) == ("ACTIVE", 1, 0)
    completed = transition_task(
        active, "COMPLETED", now=102, created_at=100, expires_at=200, run_active=True
    )
    assert (completed.status, completed.revision, completed.revocation_epoch) == (
        "COMPLETED",
        2,
        1,
    )
    with pytest.raises(LifecycleDenied):
        transition_task(
            completed, "ACTIVE", now=103, created_at=100, expires_at=200, run_active=True
        )


@pytest.mark.parametrize("target,now", [("ACTIVE", 200), ("COMPLETED", 150), ("EXPIRED", 150)])
def test_expiry_and_invalid_transition_fail_closed(target, now):
    with pytest.raises(LifecycleDenied):
        transition_task(initial(), target, now=now, created_at=100, expires_at=200, run_active=True)


def test_expiry_and_revocation_are_terminal():
    expired = transition_task(
        initial(), "EXPIRED", now=200, created_at=100, expires_at=200, run_active=True
    )
    revoked = transition_task(
        initial(), "REVOKED", now=150, created_at=100, expires_at=200, run_active=False
    )
    assert expired.revocation_epoch == revoked.revocation_epoch == 1
    for state in (expired, revoked):
        with pytest.raises(LifecycleDenied):
            transition_task(
                state, "ACTIVE", now=201, created_at=100, expires_at=300, run_active=True
            )
