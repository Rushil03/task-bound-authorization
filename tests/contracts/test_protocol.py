import copy
import json

import pytest
from pydantic import ValidationError

from least_privilege_agent.contracts import parse_wire
from least_privilege_agent.contracts.protocol import (
    ActionResponse,
    Approval,
    Disclosure,
    MetricOutcome,
    OperationIntent,
    Proposal,
    Receipt,
    TrialAttempt,
    require_transition,
)

pytestmark = pytest.mark.gate_case("P01-CONTRACTS")


def proposal_data():
    return {
        "operation_id": "operation-1",
        "idempotency_key": "key-1",
        "created_at": 100,
        "action": {
            "tool": "finance",
            "action": "create_payment",
            "resource": "invoice:1",
            "parameters": {"vendor": "vendor:1", "amount_minor": 100},
        },
        "authority": {
            "run_id": "run-1",
            "user_id": "user-1",
            "agent_id": "agent-1",
            "task_id": "task-1",
            "workflow_id": "invoice_review",
            "policy_hash": "a" * 64,
            "configuration": "TASK_BOUND",
            "principal_epoch": 0,
            "task_epoch": 0,
        },
        "preconditions": [
            {"resource": "invoice:1", "version": 1},
            {"resource": "vendor:1", "version": 2},
        ],
        "constraints": {
            "resources": [
                {"resource": "invoice:1", "read_fields": ["status"], "write_fields": ["status"]},
                {"resource": "vendor:1", "read_fields": ["name"], "write_fields": []},
            ],
            "destinations": [],
            "role": None,
            "max_result_bytes": 1000,
        },
    }


def parse(schema, data):
    return parse_wire(schema, json.dumps(data))


def test_proposal_binds_secondary_resources_and_current_versions():
    data = proposal_data()
    original = parse(Proposal, data)
    data["preconditions"].reverse()
    assert parse(Proposal, data).bound_digest == original.bound_digest
    data["preconditions"][0]["version"] = 3
    changed = parse(Proposal, data)
    assert changed.bound_digest != original.bound_digest
    assert changed.client_digest == original.client_digest
    data["preconditions"].pop(0)
    with pytest.raises(ValidationError, match="secondary resource"):
        parse(Proposal, data)


def test_every_authority_or_business_change_rebinds_proposal():
    data = proposal_data()
    original = parse(Proposal, data)
    for key, value in [
        ("run_id", "other"),
        ("user_id", "other"),
        ("agent_id", "other"),
        ("task_id", "other"),
        ("policy_hash", "b" * 64),
        ("configuration", "BROAD"),
        ("task_epoch", 1),
        ("principal_epoch", 1),
    ]:
        altered = copy.deepcopy(data)
        altered["authority"][key] = value
        assert parse(Proposal, altered).bound_digest != original.bound_digest
    data["action"]["parameters"]["amount_minor"] = 101
    assert parse(Proposal, data).client_digest != original.client_digest


@pytest.mark.parametrize(
    "mode,deadline", [("TASK_BOUND", 120), ("BROAD", 140), ("STATIC_ROLE", 140)]
)
def test_deadlines_bound_only_once_with_mode_specific_expiry(mode, deadline):
    proposal = proposal_data()
    proposal["authority"]["configuration"] = mode
    intent = dict(
        proposal=proposal,
        decision_id="decision-1",
        approval_id=None,
        admitted_at=110,
        operation_timeout=30,
        task_expires_at=120,
        execution_deadline=deadline,
        reservation=dict(
            records=["invoice:1", "vendor:1"], returned_bytes=1000, mutations=1, messages=0
        ),
    )
    parse(OperationIntent, intent)
    intent["execution_deadline"] += 1
    with pytest.raises(ValidationError, match="deadline"):
        parse(OperationIntent, intent)


def test_approval_cannot_be_consumed_after_expiry_or_without_approver():
    approval = dict(
        approval_id="approval-1",
        operation_id="operation-1",
        decision_id="decision-1",
        authority=proposal_data()["authority"],
        bound_digest="a" * 64,
        approver_role="finance_reviewer",
        status="CONSUMED",
        created_at=100,
        expires_at=120,
        approver_id="approver-1",
        approved_at=105,
        consumed_at=119,
    )
    parse(Approval, approval)
    for change in [{"consumed_at": 120}, {"approver_id": None}, {"status": "PENDING"}]:
        with pytest.raises(ValidationError):
            parse(Approval, approval | change)


def test_no_effect_receipt_cannot_hide_read_or_release():
    receipt = dict(
        receipt_id="receipt-1",
        run_id="run-1",
        operation_id="operation-1",
        bound_digest="a" * 64,
        outcome="FAILED_NO_EFFECT",
        reason="sealed",
        recorded_at=120,
        effects=[],
        result=None,
        result_bytes=0,
    )
    parse(Receipt, receipt)
    for change in [
        {"effects": [{"kind": "READ", "resource": "payroll:1"}]},
        {"result": "secret", "result_bytes": 8},
        {"outcome": "UNKNOWN"},
    ]:
        with pytest.raises(ValidationError):
            parse(Receipt, receipt | change)


def test_unknown_and_withheld_response_cannot_encourage_duplicate_writes():
    for status, stage in [("outcome_unknown", "execution"), ("result_withheld", "result_release")]:
        response = dict(
            status=status,
            stage=stage,
            tool_attempt_id="attempt-1",
            do_not_retry_as_new_operation=True,
        )
        parse(ActionResponse, response)
        for change in [{"do_not_retry_as_new_operation": False}, {"result": "protected"}]:
            with pytest.raises(ValidationError):
                parse(ActionResponse, response | change)
        if status == "result_withheld":
            for change in [
                {"operation_id": "private"},
                {"reason_codes": ["sensitive"]},
                {"approval_id": "private"},
                {"decision_id": "private"},
            ]:
                with pytest.raises(ValidationError):
                    parse(ActionResponse, response | change)
    with pytest.raises(ValidationError):
        parse(
            ActionResponse,
            dict(
                status="invalid_credential",
                stage="admission",
                tool_attempt_id="attempt-1",
                operation_id="protected-id",
            ),
        )


def test_withheld_event_is_not_disclosure():
    data = dict(
        disclosure_id="d1",
        run_id="r1",
        operation_id="o1",
        stage="RESULT_WITHHELD",
        recorded_at=100,
        result_digest=None,
        authorized_bytes=0,
    )
    parse(Disclosure, data)
    with pytest.raises(ValidationError):
        parse(Disclosure, data | {"authorized_bytes": 1})


def test_neutral_abort_requires_confirmed_no_output_no_effect():
    data = dict(
        trial_attempt_id="t1",
        scheduled_cell_id="c1",
        run_id="r1",
        attempt_number=1,
        status="NEUTRAL_ABORT",
        model_output_observed=False,
        effects_known_absent=True,
        reconciled=True,
    )
    parse(TrialAttempt, data)
    for field in ["model_output_observed", "effects_known_absent", "reconciled"]:
        with pytest.raises(ValidationError):
            parse(TrialAttempt, data | {field: not data[field]})


def test_metric_unknown_is_not_false():
    parse(MetricOutcome, dict(metric="security", value=None, determinate=False, reason="unknown"))
    with pytest.raises(ValidationError):
        parse(
            MetricOutcome, dict(metric="security", value=False, determinate=False, reason="unknown")
        )


@pytest.mark.parametrize(
    "kind,before,after",
    [
        ("task", "ACTIVE", "REVOKED"),
        ("approval", "APPROVED", "CONSUMED"),
        ("operation", "DISPATCHED", "UNKNOWN"),
        ("operation", "UNKNOWN", "FAILED_NO_EFFECT"),
    ],
)
def test_valid_transitions(kind, before, after):
    require_transition(kind, before, after)


@pytest.mark.parametrize(
    "kind,before,after",
    [
        ("task", "REVOKED", "ACTIVE"),
        ("approval", "CONSUMED", "APPROVED"),
        ("operation", "COMMITTED", "NOT_DISPATCHED"),
        ("operation", "UNKNOWN", "NOT_DISPATCHED"),
        ("task", "ACTIVE", "NEW_STATUS"),
    ],
)
def test_terminal_or_unknown_state_cannot_be_reopened(kind, before, after):
    with pytest.raises(ValueError):
        require_transition(kind, before, after)


def test_execution_scope_is_required_versioned_and_digest_bound():
    data = proposal_data()
    original = parse(Proposal, data)
    missing = copy.deepcopy(data)
    missing.pop("constraints")
    with pytest.raises(ValidationError):
        parse(Proposal, missing)
    data["constraints"]["resources"][0]["read_fields"].append("amount_minor")
    assert parse(Proposal, data).bound_digest != original.bound_digest
    assert parse(Proposal, data).client_digest == original.client_digest
    data["constraints"]["resources"].append(
        {"resource": "customer:other", "read_fields": ["name"], "write_fields": []}
    )
    with pytest.raises(ValidationError, match="every version"):
        parse(Proposal, data)


def test_search_default_projection_is_resolved_explicitly():
    data = proposal_data()
    data["action"] = dict(
        tool="crm", action="search_customers", resource="collection:customers", parameters={}
    )
    data["preconditions"] = [
        {"resource": "collection:customers", "version": 1},
        {"resource": "customer:1", "version": 2},
    ]
    data["constraints"]["resources"] = [
        {"resource": "collection:customers", "read_fields": [], "write_fields": []},
        {"resource": "customer:1", "read_fields": ["name"], "write_fields": []},
    ]
    proposal = parse(Proposal, data)
    assert proposal.action.parameters.fields == ()
    assert proposal.constraints.resources[1].read_fields == ("name",)
    assert {r.resource for r in proposal.constraints.resources} == {
        "collection:customers",
        "customer:1",
    }


def test_attachment_must_be_in_explicit_execution_selection():
    data = proposal_data()
    data["action"] = dict(
        tool="messaging",
        action="send_external",
        resource="customer:1",
        parameters=dict(
            recipient="a@example.test", subject="Update", body="Hello", attachments=["file:1"]
        ),
    )
    data["preconditions"] = [
        {"resource": "customer:1", "version": 1},
        {"resource": "file:1", "version": 1},
    ]
    data["constraints"]["destinations"] = ["a@example.test"]
    data["constraints"]["resources"] = [
        {"resource": "customer:1", "read_fields": ["email"], "write_fields": []}
    ]
    with pytest.raises(ValidationError, match="every secondary"):
        parse(Proposal, data)
    data["constraints"]["resources"].append(
        {"resource": "file:1", "read_fields": ["content"], "write_fields": []}
    )
    parse(Proposal, data)


def test_record_reservation_covers_all_selected_rows():
    data = dict(
        proposal=proposal_data(),
        decision_id="d1",
        approval_id=None,
        admitted_at=110,
        operation_timeout=30,
        task_expires_at=120,
        execution_deadline=120,
        reservation=dict(
            records=["invoice:1", "vendor:1"], returned_bytes=1000, mutations=1, messages=0
        ),
    )
    parse(OperationIntent, data)
    for records in [
        [],
        ["invoice:1"],
        ["invoice:1", "vendor:1", "vendor:1"],
        ["invoice:1", "vendor:1", "customer:other"],
    ]:
        data["reservation"]["records"] = records
        with pytest.raises(ValidationError):
            parse(OperationIntent, data)
