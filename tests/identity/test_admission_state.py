"""Task and business facts must be checked under shared admission locks."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from threading import Event

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.admission_state import TaskUnavailable, locked_task_action
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from tests.identity.test_compile import compile_example

pytestmark = pytest.mark.gate_case("P04-STATE-LOCKS")


@pytest.fixture
def stored(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    business = Database(tmp_path / "business.sqlite")
    business.initialize()
    business.seed("run-1", fixture)
    bundle = compile_example(
        (business, fixture, workflows), "support_resolution", "ticket:support-001"
    )
    control = ControlStore(tmp_path / "control.sqlite")
    control.initialize()
    control.register(bundle.provenance.run, bundle.provenance.assignment)
    control.create("create-1", bundle)
    control.transition(
        TaskTransition(
            command_id="activate-1",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    return control, business, bundle


def read_ticket():
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "crm",
                "action": "read_ticket",
                "resource": "ticket:support-001",
                "parameters": {"fields": ["subject", "status"]},
            }
        ),
    )


def test_locked_snapshot_selects_current_task_and_business_versions(stored):
    control, business, bundle = stored
    with control.connect() as connection, pytest.raises(ValueError):
        control.current_task_in(connection, bundle.task.task_id, now=102)
    with locked_task_action(
        control, business, bundle.task.task_id, read_ticket(), clock=lambda: 102
    ) as view:
        assert view.control_connection.in_transaction
        assert view.task.status == "ACTIVE"
        assert view.scope.versions[0].resource == "ticket:support-001"
        assert view.projection.selections[0].read_fields == ("status", "subject")


def test_control_and_business_writers_wait_for_locked_snapshot(stored):
    control, business, bundle = stored
    control_started = Event()
    business_started = Event()

    def close_task():
        control_started.set()
        return control.transition(
            TaskTransition(
                command_id="complete-1",
                task_id=bundle.task.task_id,
                target="COMPLETED",
                expected_revision=1,
                expected_epoch=0,
            ),
            actor="controller-1",
            now=103,
        )

    def update_business():
        business_started.set()
        with business.transaction() as connection:
            connection.execute(
                "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='status'",
                (json.dumps("resolved"), "run-1", "ticket:support-001"),
            )
            connection.execute(
                "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
                ("run-1", "ticket:support-001"),
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        with locked_task_action(
            control, business, bundle.task.task_id, read_ticket(), clock=lambda: 102
        ) as view:
            closing = pool.submit(close_task)
            updating = pool.submit(update_business)
            assert control_started.wait(1) and business_started.wait(1)
            done, _ = wait((closing, updating), timeout=0.1)
            assert not done
            assert view.task.status == "ACTIVE"
            assert view.scope.versions[0].version == 1
        assert closing.result(timeout=2).status == "COMPLETED"
        updating.result(timeout=2)
    assert (
        business.metadata(
            "run-1",
            MetadataRequest(resources=("ticket:support-001",)),
        )
        .records[0]
        .version
        == 2
    )
    with pytest.raises(TaskUnavailable):
        with locked_task_action(
            control, business, bundle.task.task_id, read_ticket(), clock=lambda: 104
        ):
            pass


def test_expiry_is_sampled_after_waiting_for_business_lock(stored):
    control, business, bundle = stored
    entered = Event()
    clock_value = [102]

    def inspect():
        entered.set()
        with locked_task_action(
            control,
            business,
            bundle.task.task_id,
            read_ticket(),
            clock=lambda: clock_value[0],
        ):
            pass

    with ThreadPoolExecutor(max_workers=1) as pool:
        with business.transaction():
            future = pool.submit(inspect)
            assert entered.wait(1)
            done, _ = wait((future,), timeout=0.1)
            assert not done
            clock_value[0] = bundle.task.expires_at
        with pytest.raises(TaskUnavailable):
            future.result(timeout=2)


def test_expiry_during_locked_work_rolls_back(stored):
    control, business, bundle = stored
    times = iter((102, bundle.task.expires_at))
    with pytest.raises(TaskUnavailable):
        with locked_task_action(
            control, business, bundle.task.task_id, read_ticket(), clock=lambda: next(times)
        ) as view:
            assert view.observed_at == 102


def test_control_commit_precedes_business_lock_release(stored):
    control, business, bundle = stored
    observed = []

    def at_control_commit(statement):
        if statement != "COMMIT":
            return
        with business.connect() as other:
            other.execute("PRAGMA busy_timeout=0")
            try:
                other.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as error:
                observed.append("database is locked" in str(error))
            else:
                observed.append(False)
                other.execute("ROLLBACK")

    with locked_task_action(
        control, business, bundle.task.task_id, read_ticket(), clock=lambda: 102
    ) as view:
        view.control_connection.set_trace_callback(at_control_commit)
    assert observed == [True]
