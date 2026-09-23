"""Task lifecycle transitions preserve terminal authority boundaries."""

from pathlib import Path

import pytest

from least_privilege_agent.identity.lifecycle import (
    LifecycleDenied,
    RunStop,
    TaskLifecycle,
    TaskTransition,
    transition_task,
)
from least_privilege_agent.identity.store import ControlConflict, ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from tests.identity.test_compile import compile_example


def initial():
    return TaskLifecycle(
        task_id="task-1",
        run_id="run-1",
        status="CREATED",
        revision=0,
        revocation_epoch=0,
        updated_at=100,
    )


@pytest.fixture
def stored(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    bundle = compile_example((db, fixture, workflows), "support_resolution", "ticket:support-001")
    store = ControlStore(tmp_path / "control.sqlite")
    store.initialize()
    store.register(bundle.provenance.run, bundle.provenance.assignment)
    store.create("create-1", bundle)
    return store, bundle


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


def test_durable_transition_retry_stale_update_and_restart(stored):
    store, bundle = stored
    task_id = bundle.task.task_id
    activate = TaskTransition(
        command_id="activate-1",
        task_id=task_id,
        target="ACTIVE",
        expected_revision=0,
        expected_epoch=0,
    )
    active = store.transition(activate, actor="controller-1", now=101)
    assert store.transition(activate, actor="controller-1", now=102) == active
    reopened = ControlStore(store.path)
    assert reopened.lifecycle(task_id)[1] == active
    with pytest.raises(ControlConflict):
        reopened.transition(
            activate.model_copy(update={"command_id": "activate-2"}),
            actor="controller-1",
            now=102,
        )
    with pytest.raises(ControlConflict):
        reopened.transition(activate, actor="other-controller", now=102)
    complete = TaskTransition(
        command_id="complete-1",
        task_id=task_id,
        target="COMPLETED",
        expected_revision=1,
        expected_epoch=0,
    )
    closed = reopened.transition(complete, actor="controller-1", now=103)
    assert (closed.status, closed.revision, closed.revocation_epoch) == ("COMPLETED", 2, 1)
    with pytest.raises(LifecycleDenied):
        reopened.transition(
            TaskTransition(
                command_id="reactivate-1",
                task_id=task_id,
                target="ACTIVE",
                expected_revision=2,
                expected_epoch=1,
            ),
            actor="controller-1",
            now=104,
        )


def test_run_stop_atomically_revokes_task_and_prevents_creation(stored):
    store, bundle = stored
    stop = RunStop(command_id="stop-1", run_id="run-1", expected_revision=0, expected_epoch=0)
    stopped = store.stop_run(stop, actor="controller-1", now=105)
    assert not stopped.active and stopped.revision == stopped.run_epoch == 1
    assert store.stop_run(stop, actor="controller-1", now=106) == stopped
    run_state, task_state = store.lifecycle(bundle.task.task_id)
    assert run_state == stopped
    assert task_state.status == "REVOKED" and task_state.revocation_epoch == 1
    with pytest.raises(ControlConflict):
        store.context("run-1")
    with pytest.raises(ControlConflict):
        store.retry(
            bundle.provenance.run,
            bundle.provenance.assignment,
            "create-1",
            bundle.provenance.request,
            bundle.provenance.authenticated_creator,
            bundle.provenance.principal_catalog_hash,
            bundle.provenance.workflow_catalog_hash,
        )
    with pytest.raises(ControlConflict):
        store.create("create-2", bundle)
