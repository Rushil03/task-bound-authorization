"""Policy-independent synthetic approval decisions over exact requests."""

from typing import Literal

from pydantic import TypeAdapter, model_validator

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Identifier, StrictModel, VersionedModel
from least_privilege_agent.contracts.protocol import Approval, Decision, Proposal
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire


class ControlledDecision(StrictModel):
    decision: Literal["APPROVED", "REJECTED"]
    label: Identifier
    synthetic_wait_seconds: Literal[0] = 0


class ControlledReview(VersionedModel):
    approval: Approval
    decision: Decision
    proposal: Proposal


class ControlledResolution(StrictModel):
    approval: Approval
    rule: ControlledDecision
    command_id: Identifier


class ControlledApprovalEvidence(VersionedModel):
    review: ControlledReview
    resolution: ControlledResolution

    @model_validator(mode="after")
    def exact_resolution(self):
        approval, proposal, decision = (
            self.review.approval,
            self.review.proposal,
            self.review.decision,
        )
        recorded = self.resolution.approval
        immutable = (
            "approval_id",
            "operation_id",
            "decision_id",
            "authority",
            "bound_digest",
            "approver_role",
            "created_at",
            "expires_at",
        )
        if (
            any(getattr(approval, key) != getattr(recorded, key) for key in immutable)
            or approval.operation_id != proposal.operation_id
            or approval.authority != proposal.authority
            or approval.bound_digest != proposal.bound_digest
            or approval.decision_id != decision.decision_id
            or decision.policy_hash != proposal.authority.policy_hash
            or decision.effect != "REQUIRE_APPROVAL"
            or recorded.approver_id is None
            or recorded.status != self.resolution.rule.decision
        ):
            raise ValueError("controlled approval evidence differs from its exact challenge")
        return self


class ControlledApprovalUnavailable(RuntimeError):
    """No fresh decision should be invented after an uncertain control response."""

    def __init__(self, command_id: str):
        super().__init__("controlled approval unavailable; reconcile the original command")
        self.command_id = command_id


def decide_controlled_approval(scenario: Scenario, action: Action) -> ControlledDecision:
    """Reject unmatched requests; never infer approval from the gateway's decision."""
    scenario = parse_wire(Scenario, canonical_bytes(scenario))
    action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
    requested = canonical_bytes(action)
    for rule in scenario.approval_rules:
        if requested == canonical_bytes(rule.action):
            return ControlledDecision(decision=rule.decision, label=rule.label)
    return ControlledDecision(decision="REJECTED", label="unmatched_request")


def resolve_controlled_approval_with_evidence(
    scenario: Scenario,
    client,
    *,
    approval_id: str,
    approver_token: str,
    command_id: str,
) -> ControlledApprovalEvidence:
    """Use an independently provisioned approver client and credential, never an agent token."""
    approval_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
    command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
    if not approver_token or not isinstance(approver_token, str):
        raise ValueError("approver credential is required")
    path = f"/v1/approver/approvals/{approval_id}"
    headers = {"Authorization": f"Bearer {approver_token}"}
    try:
        shown = client.get(path, headers=headers)
        if shown.status_code != 200:
            raise ControlledApprovalUnavailable(command_id)
        review = parse_wire(ControlledReview, canonical_bytes(shown.json()))
        approval, proposal = review.approval, review.proposal
        if (
            approval.approval_id != approval_id
            or approval.operation_id != proposal.operation_id
            or approval.authority != proposal.authority
            or approval.bound_digest != proposal.bound_digest
            or approval.decision_id != review.decision.decision_id
            or review.decision.effect != "REQUIRE_APPROVAL"
        ):
            raise ControlledApprovalUnavailable(command_id)
        rule = decide_controlled_approval(scenario, proposal.action)
        command = {"schema_version": 1, "command_id": command_id, "decision": rule.decision}
        resolved = client.post(
            f"{path}/decision",
            headers={**headers, "Content-Type": "application/json"},
            content=canonical_bytes(command),
        )
        if resolved.status_code != 200:
            raise ControlledApprovalUnavailable(command_id)
        recorded = parse_wire(Approval, canonical_bytes(resolved.json()))
        if (
            recorded.approval_id != approval_id
            or recorded.operation_id != approval.operation_id
            or recorded.bound_digest != approval.bound_digest
            or recorded.authority != approval.authority
            or recorded.status != rule.decision
        ):
            raise ControlledApprovalUnavailable(command_id)
        return ControlledApprovalEvidence(
            review=review,
            resolution=ControlledResolution(approval=recorded, rule=rule, command_id=command_id),
        )
    except ControlledApprovalUnavailable:
        raise
    except Exception as error:
        raise ControlledApprovalUnavailable(command_id) from error


def resolve_controlled_approval(scenario, client, *, approval_id, approver_token, command_id):
    """Preserve the existing resolution API while retaining evidence when requested."""
    return resolve_controlled_approval_with_evidence(
        scenario,
        client,
        approval_id=approval_id,
        approver_token=approver_token,
        command_id=command_id,
    ).resolution
