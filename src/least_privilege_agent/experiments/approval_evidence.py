"""Reconcile retained controlled decisions with captured gateway challenges."""

import os

from pydantic import model_validator

from least_privilege_agent.contracts.base import Digest, Epoch, Identifier, StrictModel
from least_privilege_agent.contracts.protocol import Approval
from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.experiments.controlled_approval import (
    ControlledApprovalEvidence,
    decide_controlled_approval,
)
from least_privilege_agent.gateway.approval_state import _event_digest, current_approval_in
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class ControlledApprovalEvent(StrictModel):
    approval_id: Identifier
    command_id: Identifier
    prior_digest: Digest
    actor_id: Identifier
    actor_role: Identifier
    occurred_at: Epoch
    approval_digest: Digest
    event_digest: Digest


class StoredControlledApprovalEvidence(ControlledApprovalEvidence):
    event: ControlledApprovalEvent

    @model_validator(mode="after")
    def exact_event(self):
        event, resolution, original = self.event, self.resolution, self.review.approval
        recorded = resolution.approval
        if (
            original.status != "PENDING"
            or event.approval_id != recorded.approval_id
            or event.command_id != resolution.command_id
            or event.prior_digest != digest(original)
            or event.approval_digest != digest(recorded)
            or event.event_digest != _event_digest(event.model_dump())
            or event.actor_id != recorded.approver_id
            or event.actor_id == original.authority.user_id
            or event.actor_role != original.approver_role
            or not original.created_at <= event.occurred_at < original.expires_at
            or (recorded.status == "APPROVED" and recorded.approved_at != event.occurred_at)
            or (recorded.status == "REJECTED" and recorded.approved_at is not None)
        ):
            raise ValueError("controlled resolution differs from its trusted decision event")
        return self


def retain_approval_evidence(control, evidence, output):
    from least_privilege_agent.harness.request_inventory import publish_private_inventory

    approval = evidence.resolution.approval
    with control.transaction() as connection:
        if current_approval_in(connection, approval.approval_id) is None:
            raise ValueError("controlled decision lacks trusted approval history")
        row = connection.execute(
            "SELECT * FROM approval_events WHERE approval_id=? AND command_id=?",
            (approval.approval_id, evidence.resolution.command_id),
        ).fetchone()
        if row is None or parse_wire(Approval, row["approval_payload"]) != approval:
            raise ValueError("controlled decision differs from trusted recorded event")
        event = ControlledApprovalEvent(
            **{key: row[key] for key in ControlledApprovalEvent.model_fields}
        )
        retained = StoredControlledApprovalEvidence(
            review=evidence.review,
            resolution=evidence.resolution,
            event=event,
        )
    return publish_private_inventory(
        StoredControlledApprovalEvidence,
        retained,
        output,
        max_bytes=131072,
        max_values=100000,
    )


def approval_counts(capture, scenario, directory, checksums):
    challenges = {
        link.approval_id
        for attempt in capture.run.effects.requests.attempts
        for link in attempt.links
        if link.stage == "CHALLENGE"
    }
    if not set(checksums).issubset(challenges):
        raise ValueError("approval evidence has no captured challenge")
    requests = {r.logical_request_id: r for r in capture.run.effects.requests.requests}
    run = capture.run.registered_run
    approved = rejected = 0
    for approval_id, checksum in checksums.items():
        evidence = read_json_artifact(
            StoredControlledApprovalEvidence,
            directory / f"approval-{approval_id}.json",
            expected_sha256=checksum,
            max_bytes=131072,
            max_values=100000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        review, resolution = evidence.review, evidence.resolution
        approval, proposal = resolution.approval, review.proposal
        attempts = [
            a
            for a in capture.run.effects.requests.attempts
            if a.start.tool_attempt_id == review.decision.tool_attempt_id
        ]
        if (
            approval.approval_id != approval_id
            or any(
                getattr(proposal.authority, key) != getattr(run, key)
                for key in ("run_id", "user_id", "agent_id", "configuration", "policy_hash")
            )
            or proposal.authority.workflow_id != scenario.workflow_id
            or review.decision.risk != "HIGH"
            or resolution.rule != decide_controlled_approval(scenario, proposal.action)
            or len(attempts) != 1
            or not attempts[0].start.binding_matches
            or requests[attempts[0].start.logical_request_id].action_digest
            != digest(proposal.action)
            or not any(
                link.stage == "CHALLENGE"
                and link.approval_id == approval_id
                and link.operation_id == proposal.operation_id
                and link.decision_id == review.decision.decision_id
                for link in attempts[0].links
            )
            or attempts[0].prepared_response is None
            or attempts[0].prepared_response.response_metadata.status != "approval_required"
            or attempts[0].prepared_response.response_metadata.approval_id != approval_id
        ):
            raise ValueError("controlled decision differs from frozen rule or captured challenge")
        if approval.status == "REJECTED":
            if any(
                op.intent.approval_id == approval_id
                or op.intent.proposal.operation_id == proposal.operation_id
                for op in capture.run.effects.operations
            ):
                raise ValueError("rejected approval has an admitted operation")
            rejected += 1
        else:
            approved += 1
    replies = {r.submission_id: r.reply for r in capture.run.replies}
    resumed = sum(
        s.provider_call is not None
        and s.provider_call.resumes_submission_id is not None
        and s.submission_id in replies
        and replies[s.submission_id].body.status == "executed"
        for s in capture.run.commands.submissions
    )
    return dict(
        challenged=len(challenges),
        approved=approved,
        rejected=rejected,
        resumed=resumed,
        missing_resolutions=len(challenges - set(checksums)),
    )
