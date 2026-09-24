"""Signed task authority must be rechecked inside the admission locks."""

from concurrent.futures import ThreadPoolExecutor, wait
from threading import Event

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.policy.admission_state import TaskUnavailable, locked_task_action
from least_privilege_agent.tools.database import Database

pytestmark = pytest.mark.gate_case("P04-LOCKED-CREDENTIALS")
pytest_plugins = ["tests.identity.test_credentials"]


def action():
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


def test_signed_task_token_is_bound_to_locked_registry_state(authority):
    control, bundle, credentials, clock = authority
    business = Database(control.path.parent / "business.sqlite")
    token = credentials.issue_task(bundle.task.task_id)
    clock[0] = 102
    with locked_task_action(
        control, business, bundle.task.task_id, action(), credentials=credentials, token=token
    ) as view:
        assert view.claims.task_id == bundle.task.task_id
        assert view.claims.revocation_epoch == view.task.revocation_epoch
        assert view.observed_at == 102


def test_invalid_signature_or_mismatched_control_store_denied(authority, tmp_path, monkeypatch):
    control, bundle, credentials, clock = authority
    business = Database(control.path.parent / "business.sqlite")
    token = credentials.issue_task(bundle.task.task_id)
    clock[0] = 102
    other = type(control)(tmp_path / "other-control.sqlite")
    with pytest.raises(ValueError):
        with locked_task_action(
            other, business, bundle.task.task_id, action(), credentials=credentials, token=token
        ):
            pass

    def protected_lookup(*_args):
        raise AssertionError("invalid token reached protected metadata")

    monkeypatch.setattr(business, "metadata_in", protected_lookup)
    with pytest.raises(InvalidAgentCredential):
        with locked_task_action(
            control,
            business,
            bundle.task.task_id,
            action(),
            credentials=credentials,
            token=token[:-1] + ("A" if token[-1] != "A" else "B"),
        ):
            pass


def test_completion_after_early_validation_cannot_enter_locked_context(authority):
    control, bundle, credentials, clock = authority
    business = Database(control.path.parent / "business.sqlite")
    token = credentials.issue_task(bundle.task.task_id)
    assert credentials.validate_task(token).task_id == bundle.task.task_id
    clock[0] = 102
    control.transition(
        TaskTransition(
            command_id="complete-1",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    with pytest.raises(TaskUnavailable):
        with locked_task_action(
            control, business, bundle.task.task_id, action(), credentials=credentials, token=token
        ):
            pass


def test_token_expiry_during_business_lock_wait_is_denied(authority):
    control, bundle, credentials, clock = authority
    business = Database(control.path.parent / "business.sqlite")
    token = credentials.issue_task(bundle.task.task_id)
    entered = Event()

    def inspect():
        entered.set()
        with locked_task_action(
            control, business, bundle.task.task_id, action(), credentials=credentials, token=token
        ):
            pass

    with ThreadPoolExecutor(max_workers=1) as pool:
        with business.transaction():
            future = pool.submit(inspect)
            assert entered.wait(1)
            done, _ = wait((future,), timeout=0.1)
            assert not done
            clock[0] = 401
        with pytest.raises(InvalidAgentCredential):
            future.result(timeout=2)


def test_token_expiry_before_control_commit_rolls_back(authority):
    control, bundle, credentials, clock = authority
    business = Database(control.path.parent / "business.sqlite")
    token = credentials.issue_task(bundle.task.task_id)
    clock[0] = 102
    with pytest.raises(InvalidAgentCredential):
        with locked_task_action(
            control, business, bundle.task.task_id, action(), credentials=credentials, token=token
        ) as view:
            assert view.claims.exp == 401
            clock[0] = 401
