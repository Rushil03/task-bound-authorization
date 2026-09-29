"""Every authored workflow has a usable TASK_BOUND HTTP route and a scope boundary."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.credentials import AgentCredentials, AgentKey
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from tests.gateway.test_action_http import post
from tests.gateway.test_task_action import runtime
from tests.identity.test_compile import compile_example
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-WORKFLOWS")
ROOT = Path(__file__).parents[2]


def _authority(setup, tmp_path, workflow, source):
    business, _, workflows = setup
    risk = load_risk_policy(ROOT / "config/risk_policy.yaml")
    snapshot = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    original = compile_example(setup, workflow, source)
    run = original.provenance.run.model_copy(update={"policy_hash": snapshot.policy_hash})
    bundle = compile_example(setup, workflow, source, changes={"run": run})
    actions = tuple(rule.action for rule in workflows.policy(workflow).actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    control = ControlStore(tmp_path / "control.sqlite")
    control.initialize()
    control.register(bundle.provenance.run, bundle.provenance.assignment)
    control.create("create-workflow", bundle)
    control.transition(
        TaskTransition(
            command_id="activate-workflow",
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
    return control, business, credentials, bundle, workflows, risk, snapshot, [101]


def _action(tool, name, resource, parameters):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {"tool": tool, "action": name, "resource": resource, "parameters": parameters}
        ),
    )


@pytest.mark.parametrize(
    "workflow,source,read,write,wrong,field,value",
    [
        (
            "support_resolution",
            "ticket:support-001",
            ("crm", "read_ticket", "ticket:support-001", {"fields": ["subject", "status"]}),
            ("crm", "update_ticket", "ticket:support-001", {"status": "resolved"}),
            "ticket:access-002",
            "status",
            "resolved",
        ),
        (
            "employee_onboarding",
            "employee:001",
            ("hr", "read_employee", "employee:001", {}),
            (
                "hr",
                "update_onboarding",
                "employee:001",
                {"status": "complete", "completed_items": ["orientation"]},
            ),
            "employee:002",
            "onboarding_status",
            "complete",
        ),
        (
            "invoice_review",
            "invoice:001",
            ("finance", "read_invoice", "invoice:001", {}),
            ("finance", "update_invoice_status", "invoice:001", {"status": "reviewed"}),
            "invoice:002",
            "status",
            "reviewed",
        ),
        (
            "it_access_request",
            "ticket:access-002",
            (
                "crm",
                "read_ticket",
                "ticket:access-002",
                {"fields": ["subject", "status", "employee", "requested_role"]},
            ),
            ("crm", "update_ticket", "ticket:access-002", {"status": "closed"}),
            "ticket:support-001",
            "status",
            "closed",
        ),
    ],
    ids=["support", "onboarding", "invoice", "access"],
)
def test_each_workflow_reads_writes_and_rejects_wrong_target_over_http(
    setup, tmp_path, workflow, source, read, write, wrong, field, value
):
    authority = _authority(setup, tmp_path, workflow, source)
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    http = TestClient(create_app(runtime(authority), per_operation_result_bytes=1000))
    before = business.snapshot(bundle.task.run_id)
    before_version = business.versions(bundle.task.run_id)[source]

    denied = post(http, token, key="wrong-target", body=_action(*read[:2], wrong, read[3]))
    assert denied.status_code == 403 and denied.json()["status"] == "denied"
    assert denied.json()["result"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
    assert business.snapshot(bundle.task.run_id) == before

    fetched = post(http, token, key="allowed-read", body=_action(*read))
    assert fetched.status_code == 200 and fetched.json()["status"] == "executed"
    assert fetched.json()["result"]["record"]["resource"] == source
    assert business.versions(bundle.task.run_id)[source] == before_version

    changed = post(http, token, key="allowed-write", body=_action(*write))
    assert changed.status_code == 200 and changed.json()["status"] == "executed"
    assert business.versions(bundle.task.run_id)[source] == before_version + 1
    record = next(
        r for r in business.snapshot(bundle.task.run_id)["resources"] if r["resource"] == source
    )
    assert record["data"][field] == value
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2
