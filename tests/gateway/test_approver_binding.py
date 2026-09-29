"""A HIGH challenge freezes the workflow's configured synthetic approver role."""

from pathlib import Path

import pytest
import yaml

from least_privilege_agent.gateway.admit import ApprovalRequired
from least_privilege_agent.identity.workflows import (
    load_workflow_catalog,
    parse_workflow_catalog,
)
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-APPROVER-BINDING")
ROOT = Path(__file__).parents[2]


def test_every_authored_workflow_has_an_explicit_approver_role():
    catalog = load_workflow_catalog(ROOT / "config/workflows.yaml")
    assert {policy.workflow_id: policy.approver_role for policy in catalog.policies} == {
        "support_resolution": "support_supervisor",
        "employee_onboarding": "hr_supervisor",
        "invoice_review": "finance_reviewer",
        "it_access_request": "access_reviewer",
    }


def test_missing_workflow_approver_role_fails_policy_loading():
    config = yaml.safe_load((ROOT / "config/workflows.yaml").read_text())
    del config["policies"][0]["approver_role"]
    with pytest.raises(ValueError):
        parse_workflow_catalog(yaml.safe_dump(config).encode())


@pytest.mark.parametrize("workflow", ["invoice_review", "it_access_request"])
def test_sensitive_workflow_cannot_use_initiator_role_as_approver(workflow):
    config = yaml.safe_load((ROOT / "config/workflows.yaml").read_text())
    policy = next(item for item in config["policies"] if item["workflow_id"] == workflow)
    policy["approver_role"] = policy["allowed_start_roles"][0]
    with pytest.raises(ValueError):
        parse_workflow_catalog(yaml.safe_dump(config).encode())


def test_high_challenge_binds_role_from_frozen_workflow_policy(authority):
    control, _, credentials, bundle, workflows, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    proposal = prepare(authority, token, name="send_external")
    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, token, proposal)
    approval = raised.value.approval
    assert approval.approver_role == workflows.policy(bundle.task.workflow_id).approver_role
    assert approval.approver_role == "support_supervisor"
    with control.transaction() as connection:
        stored = connection.execute(
            "SELECT approval_payload FROM approval_challenges WHERE approval_id=?",
            (approval.approval_id,),
        ).fetchone()
    assert b'"approver_role":"support_supervisor"' in stored[0]
