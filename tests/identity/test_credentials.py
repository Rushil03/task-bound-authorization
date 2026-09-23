"""Agent tokens bind to current task or baseline registry authority."""

from pathlib import Path

import jwt
import pytest

from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.credentials import (
    AgentCredentials,
    AgentKey,
    InvalidAgentCredential,
)
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from tests.identity.test_compile import compile_example


@pytest.fixture
def authority(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    bundle = compile_example((db, fixture, workflows), "support_resolution", "ticket:support-001")
    actions = tuple(rule.action for rule in workflows.policy("support_resolution").actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    assert principals.catalog_hash == bundle.provenance.principal_catalog_hash
    store = ControlStore(tmp_path / "control.sqlite")
    store.initialize()
    store.register(bundle.provenance.run, bundle.provenance.assignment)
    store.create("create-1", bundle)
    store.transition(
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
    clock = [101]
    credentials = AgentCredentials(
        issuer="test-agent-issuer",
        task_key=AgentKey("task-key", b"t" * 32),
        baseline_key=AgentKey("baseline-key", b"b" * 32),
        store=store,
        principals=principals,
        clock=lambda: clock[0],
        jti_factory=lambda: "test-jti",
    )
    return store, bundle, credentials, clock


def test_task_token_is_capped_to_task_and_rejected_after_completion(authority):
    store, bundle, credentials, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    claims = credentials.validate_task(token)
    assert claims.exp == 401
    assert (claims.run_id, claims.task_id, claims.user_id, claims.sub) == (
        bundle.task.run_id,
        bundle.task.task_id,
        bundle.task.user_id,
        bundle.task.agent_id,
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(token)
    clock[0] = 102
    store.transition(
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
        credentials.validate_task(token)


def test_forged_header_claims_or_signature_denied(authority):
    _, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    body = jwt.decode(token, options={"verify_signature": False})
    key = b"t" * 32
    for claim, value in (
        ("user_id", "other-user"),
        ("run_id", "other-run"),
        ("workflow_id", "invoice_review"),
        ("revocation_epoch", 1),
        ("exp", 701),
    ):
        altered = jwt.encode(
            {**body, claim: value},
            key,
            algorithm="HS256",
            headers={"kid": "task-key", "typ": "lpa-task+jwt"},
        )
        with pytest.raises(InvalidAgentCredential):
            credentials.validate_task(altered)
    wrong_key = jwt.encode(
        body,
        b"x" * 32,
        algorithm="HS256",
        headers={"kid": "task-key", "typ": "lpa-task+jwt"},
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(wrong_key)
    wrong_type = jwt.encode(
        body,
        key,
        algorithm="HS256",
        headers={"kid": "task-key", "typ": "lpa-baseline+jwt"},
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(wrong_type)


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
def test_baseline_refresh_survives_transport_expiry_but_not_run_stop(authority, mode):
    store, bundle, credentials, clock = authority
    run = bundle.provenance.run.model_copy(update={"run_id": "run-baseline", "configuration": mode})
    assignment = bundle.provenance.assignment.model_copy(
        update={"assignment_id": "assignment-baseline", "run_id": "run-baseline"}
    )
    store.register(run, assignment)
    first = credentials.issue_baseline(run.run_id)
    assert credentials.validate_baseline(first).configuration == mode
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(first)
    clock[0] = 402
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(first)
    refreshed = credentials.issue_baseline(run.run_id)
    assert credentials.validate_baseline(refreshed).exp == 702
    store.stop_run(
        RunStop(
            command_id="stop-baseline", run_id=run.run_id, expected_revision=0, expected_epoch=0
        ),
        actor="controller-1",
        now=403,
    )
    clock[0] = 403
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(refreshed)
