"""Risk outcomes are enforced after exact scope projection on the live HTTP path."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.credentials import AgentCredentials, AgentKey
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import compile_example
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-RISK")
ROOT = Path(__file__).parents[2]


def test_low_executes_and_high_persists_pending_approval_without_effect(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    http = client(authority)
    low = post(http, token, key="risk-low", body=action())
    high = post(http, token, key="risk-high", body=action("send_external"))
    assert low.status_code == 200 and low.json()["result"] is not None
    assert high.status_code == 202 and high.json()["status"] == "approval_required"
    assert high.json()["approval_id"] is not None and high.json()["result"] is None
    with control.transaction() as connection:
        decisions = [
            json.loads(row[0])
            for row in connection.execute("SELECT decision_payload FROM admissions").fetchall()
        ]
        assert len(decisions) == 1 and decisions[0]["risk"] == "LOW"
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def _restricted_invoice_authority(setup, tmp_path):
    business, _, workflows = setup
    with business.transaction() as connection:
        row = connection.execute(
            "SELECT metadata FROM resources WHERE run_id=? AND resource=?",
            ("run-1", "invoice:001"),
        ).fetchone()
        metadata = json.loads(row[0])
        metadata["sensitivity"] = "RESTRICTED"
        metadata["field_sensitivity"] = {
            field: "RESTRICTED" for field in metadata["field_sensitivity"]
        }
        connection.execute(
            "UPDATE resources SET metadata=?, version=version+1 WHERE run_id=? AND resource=?",
            (json.dumps(metadata), "run-1", "invoice:001"),
        )
    risk = load_risk_policy(ROOT / "config/risk_policy.yaml")
    snapshot = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    initial = compile_example(setup, "invoice_review", "invoice:001")
    run = initial.provenance.run.model_copy(update={"policy_hash": snapshot.policy_hash})
    bundle = compile_example(setup, "invoice_review", "invoice:001", changes={"run": run})
    actions = tuple(rule.action for rule in workflows.policy("invoice_review").actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    control = ControlStore(tmp_path / "restricted-control.sqlite")
    control.initialize()
    control.register(bundle.provenance.run, bundle.provenance.assignment)
    control.create("create-restricted", bundle)
    control.transition(
        TaskTransition(
            command_id="activate-restricted",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    credentials = AgentCredentials(
        issuer="test-agent-issuer",
        task_key=AgentKey("task-key", b"t" * 32),
        baseline_key=AgentKey("baseline-key", b"b" * 32),
        store=control,
        principals=principals,
        clock=lambda: 101,
        jti_factory=lambda: "test-jti",
    )
    parts = (control, business, credentials, bundle, workflows, risk, snapshot, [101])
    dispatcher, _, _ = gateway(parts)
    orchestrator = TaskActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    )
    return parts, TestClient(create_app(orchestrator, per_operation_result_bytes=1000))


def test_restricted_invoice_critical_action_denies_without_admission_or_tool(setup, tmp_path):
    authority, http = _restricted_invoice_authority(setup, tmp_path)
    token = authority[2].issue_task(authority[3].task.task_id)
    critical = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "finance",
                "action": "approve_invoice",
                "resource": "invoice:001",
                "parameters": {"reason": "Synthetic approval"},
            }
        ),
    )
    result = post(http, token, key="risk-critical", body=critical)
    assert result.status_code == 403 and result.json()["status"] == "denied"
    assert result.json()["result"] is None
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 0
