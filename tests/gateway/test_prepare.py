"""Proposal construction binds authenticated requests to current locked state."""

import json

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.prepare import prepare_task_proposal
from least_privilege_agent.gateway.proposals import ProposalConflict
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.policy.projection import ProjectionDenied
from least_privilege_agent.tools.database import Database

pytestmark = pytest.mark.gate_case("P04-PROPOSAL-CONSTRUCTION")
pytest_plugins = ["tests.identity.test_credentials"]


def read_ticket(*, fields=("subject", "status"), resource="ticket:support-001"):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "crm",
                "action": "read_ticket",
                "resource": resource,
                "parameters": {"fields": list(fields)},
            }
        ),
    )


def prepare(authority, token, *, key="key-1", operation="operation-1", action=None, limit=1000):
    control, _, credentials, _ = authority
    business = Database(control.path.parent / "business.sqlite")
    return prepare_task_proposal(
        control,
        business,
        credentials,
        token,
        key,
        operation,
        action or read_ticket(),
        max_result_bytes=limit,
    )


def test_new_proposal_binds_current_authority_fields_and_versions(authority):
    control, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    prepared = prepare(authority, token)
    proposal = prepared.proposal
    assert not prepared.reused
    assert proposal.authority.task_id == bundle.task.task_id
    assert proposal.authority.policy_hash == bundle.task.policy_hash
    assert (proposal.authority.principal_epoch, proposal.authority.task_epoch) == (0, 0)
    assert proposal.preconditions[0].resource == "ticket:support-001"
    assert proposal.preconditions[0].version == 1
    assert proposal.constraints.resources[0].read_fields == ("status", "subject")
    assert proposal.constraints.max_result_bytes == 1000
    with control.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 1


def test_retry_returns_original_before_business_refresh(authority, monkeypatch):
    control, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    original = prepare(authority, token).proposal

    def no_refresh(*_args, **_kwargs):
        raise AssertionError("matching retry must not refresh business metadata")

    monkeypatch.setattr(Database, "metadata_in", no_refresh)
    repeated = prepare(authority, token, operation="ignored-new-operation")
    assert repeated.reused
    assert repeated.proposal == original


def test_reused_key_rejects_changed_action_or_output_limit(authority):
    _, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    prepare(authority, token)
    with pytest.raises(ProposalConflict):
        prepare(authority, token, action=read_ticket(fields=("status",)))
    with pytest.raises(ProposalConflict):
        prepare(authority, token, limit=999)


def test_new_key_fails_after_task_completion_but_signed_retry_is_recoverable(authority):
    control, bundle, credentials, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    original = prepare(authority, token).proposal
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
    with pytest.raises(InvalidAgentCredential):
        prepare(authority, token, key="key-2", operation="operation-2")
    assert prepare(authority, token).proposal == original


def test_bad_token_and_wrong_target_never_record_proposal(authority):
    control, bundle, credentials, _ = authority
    with pytest.raises(InvalidAgentCredential):
        prepare(authority, "not-a-token")
    token = credentials.issue_task(bundle.task.task_id)
    with pytest.raises(ProjectionDenied):
        prepare(authority, token, action=read_ticket(resource="ticket:support-002"))
    with control.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0


def test_new_key_uses_advanced_current_business_version(authority):
    control, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    business = Database(control.path.parent / "business.sqlite")
    with business.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='status'",
            (json.dumps("in_progress"), "run-1", "ticket:support-001"),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:support-001"),
        )
    prepared = prepare(authority, token)
    assert prepared.proposal.preconditions[0].version == 2


def test_new_proposal_above_task_return_limit_never_persists(authority):
    control, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    with pytest.raises(ValueError, match="proposal exceeds current task authority"):
        prepare(authority, token, limit=bundle.task.limits.returned_bytes + 1)
    with control.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
