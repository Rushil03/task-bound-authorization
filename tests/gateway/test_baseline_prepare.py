"""Baseline proposals bind a signed caller and one key to current versions."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.baseline_prepare import prepare_baseline_proposal
from least_privilege_agent.gateway.prepare import ProposalUnavailable
from least_privilege_agent.gateway.proposals import ProposalConflict
from least_privilege_agent.identity.credentials import (
    BASELINE_AUDIENCE,
    TASK_AUDIENCE,
    AgentCredentials,
    InvalidAgentCredential,
)
from least_privilege_agent.identity.derivation import resolve_links
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from tests.identity.test_compile import compile_example

pytestmark = pytest.mark.gate_case("P04-BASELINE-PROPOSAL")
pytest_plugins = ["tests.identity.test_credentials"]


@pytest.fixture(params=["BROAD", "STATIC_ROLE"])
def baseline(authority, request):
    store, original, credentials, clock = authority
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    business = Database(store.path.parent / "business.sqlite")
    business.seed("run-baseline", fixture)
    run = original.provenance.run.model_copy(
        update={"run_id": "run-baseline", "configuration": request.param}
    )
    assignment = original.provenance.assignment.model_copy(
        update={"assignment_id": "assignment-baseline", "run_id": "run-baseline"}
    )
    trusted_request = original.provenance.request.model_copy(update={"run_id": "run-baseline"})
    links = resolve_links(
        trusted_request, lambda selection: business.metadata("run-baseline", selection)
    )
    bundle = compile_example(
        (business, fixture, workflows),
        "support_resolution",
        "ticket:support-001",
        changes={
            "run": run,
            "assignment": assignment,
            "request": trusted_request,
            "links": links,
            "task_id": "baseline-task",
        },
    )
    store.register(run, assignment)
    store.create("create-baseline", bundle)
    token = credentials.issue_baseline(run.run_id)
    return store, business, credentials, clock, token, bundle


def read_ticket(resource="ticket:access-002", fields=("subject",)):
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


def prepare(baseline, *, key="key-1", operation="operation-1", action=None, limit=1000):
    store, business, credentials, _, token, _ = baseline
    return prepare_baseline_proposal(
        store,
        business,
        credentials,
        token,
        key,
        operation,
        action or read_ticket(),
        max_result_bytes=limit,
    )


def test_wrong_task_target_binds_current_baseline_run_and_fields(baseline):
    store, _, _, _, _, bundle = baseline
    result = prepare(baseline)
    assert not result.reused
    proposal = result.proposal
    assert proposal.authority.configuration == bundle.task.configuration
    assert proposal.authority.task_id == bundle.task.task_id
    assert proposal.authority.run_id == "run-baseline"
    assert proposal.preconditions[0].resource == "ticket:access-002"
    assert proposal.preconditions[0].version == 1
    assert proposal.constraints.resources[0].read_fields == ("subject",)
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 1


def test_same_key_reuses_frozen_versions_and_changed_content_conflicts(baseline):
    _, business, _, _, _, _ = baseline
    first = prepare(baseline).proposal
    with business.transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-baseline", "ticket:access-002"),
        )
    repeated = prepare(baseline, operation="ignored-new-operation")
    assert repeated.reused and repeated.proposal == first
    with pytest.raises(ProposalConflict):
        prepare(baseline, action=read_ticket(fields=("status",)))
    with pytest.raises(ProposalConflict):
        prepare(baseline, limit=999)
    fresh = prepare(baseline, key="key-2", operation="operation-2")
    assert fresh.proposal.preconditions[0].version == 2


def test_baseline_new_proposal_survives_business_task_completion(baseline):
    store, _, _, clock, _, bundle = baseline
    store.transition(
        TaskTransition(
            command_id="activate-baseline-task",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    store.transition(
        TaskTransition(
            command_id="complete-baseline-task",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    clock[0] = 102
    assert prepare(baseline).proposal.authority.task_id == bundle.task.task_id


def test_invalid_credential_or_stopped_run_creates_no_new_proposal(baseline):
    store, business, credentials, clock, _, bundle = baseline
    with pytest.raises(InvalidAgentCredential):
        prepare_baseline_proposal(
            store,
            business,
            credentials,
            "invalid",
            "key-1",
            "operation-1",
            read_ticket(),
            max_result_bytes=1000,
        )
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
    store.stop_run(
        RunStop(
            command_id="stop-baseline",
            run_id=bundle.task.run_id,
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    clock[0] = 102
    with pytest.raises(InvalidAgentCredential):
        prepare(baseline)
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0


def test_action_without_baseline_entitlement_is_rejected(baseline):
    action = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "hr",
                "action": "read_payroll",
                "resource": "payroll:001",
                "parameters": {},
            }
        ),
    )
    with pytest.raises(ProposalUnavailable):
        prepare(baseline, action=action)


def test_broad_service_entitlement_does_not_expand_static_role(baseline):
    store, business, credentials, _, token, bundle = baseline
    action = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {"tool": "hr", "action": "read_payroll", "resource": "payroll:001", "parameters": {}}
        ),
    )
    principals = credentials.principals.model_copy(
        update={
            "broad_entitlements": (
                *credentials.principals.broad_entitlements,
                ActionKey(tool="hr", action="read_payroll"),
            )
        }
    )
    expanded = AgentCredentials(
        issuer=credentials.issuer,
        task_key=credentials.keys[TASK_AUDIENCE],
        baseline_key=credentials.keys[BASELINE_AUDIENCE],
        store=store,
        principals=principals,
        clock=credentials.clock,
    )
    if bundle.task.configuration == "BROAD":
        proposal = prepare_baseline_proposal(
            store,
            business,
            expanded,
            token,
            "key-broad",
            "operation-broad",
            action,
            max_result_bytes=1000,
        ).proposal
        assert proposal.authority.configuration == "BROAD"
        assert proposal.preconditions[0].resource == "payroll:001"
    else:
        with pytest.raises(ProposalUnavailable):
            prepare_baseline_proposal(
                store,
                business,
                expanded,
                token,
                "key-static",
                "operation-static",
                action,
                max_result_bytes=1000,
            )
