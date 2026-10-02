"""Compose mode-specific admission with common recovery and protected response gates."""

import sqlite3
from collections.abc import Callable
from uuid import uuid4

from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import Identifier, PositiveCount
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.gateway.admissions import AdmissionConflict, AdmissionCorrupt
from least_privilege_agent.gateway.admit import (
    AdmissionUnavailable,
    ApprovalRequired,
    admit_task_operation,
)
from least_privilege_agent.gateway.approval_state import ApprovalStateCorrupt, current_approval_in
from least_privilege_agent.gateway.budgets import BudgetExceeded, BudgetUnavailable
from least_privilege_agent.gateway.challenges import ChallengeCorrupt, ChallengeUnavailable
from least_privilege_agent.gateway.prepare import ProposalUnavailable, prepare_task_proposal
from least_privilege_agent.gateway.proposals import ProposalConflict
from least_privilege_agent.gateway.recovery_state import RecoveryConflict, lookup_state_in
from least_privilege_agent.gateway.release import (
    AuthorizedRelease,
    DisclosureCorrupt,
    ReleaseUnavailable,
    authorize_task_release,
    emit_task_result,
    record_unreleased_result,
)
from least_privilege_agent.gateway.request_capture import CaptureUnavailable, capture_request
from least_privilege_agent.gateway.request_outcomes import record_prepared_response
from least_privilege_agent.gateway.tool_dispatch import ToolDispatcher
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.versions import ScopeChanged
from least_privilege_agent.identity.workflows import WorkflowCatalog
from least_privilege_agent.policy.binding import GatewayPolicySnapshot, PolicyDrift
from least_privilege_agent.policy.projection import ProjectionDenied
from least_privilege_agent.policy.risk import RiskPolicy
from least_privilege_agent.tools.database import Database


def _new_id() -> Identifier:
    return str(uuid4())


class _ActionOrchestrator:
    """Internal adapter; an HTTP layer must still authenticate and bound wire input."""

    def __init__(
        self,
        control: ControlStore,
        business: Database,
        credentials: AgentCredentials,
        workflows: WorkflowCatalog,
        risk_policy: RiskPolicy,
        snapshot: GatewayPolicySnapshot,
        dispatcher: ToolDispatcher,
    ):
        if control.path.resolve() != dispatcher.control.path.resolve():
            raise ValueError("admission and dispatch stores must match")
        self.control = control
        self.business = business
        self.credentials = credentials
        self.workflows = workflows
        self.risk_policy = risk_policy
        self.snapshot = snapshot
        self.dispatcher = dispatcher

    def execute(
        self,
        token: str,
        idempotency_key: Identifier,
        action: Action,
        *,
        max_result_bytes: PositiveCount,
        readiness: Callable[[], bool] | None = None,
    ) -> ActionResponse:
        request_attempt = _new_id()
        try:
            claims = self.authenticate(token)
            compatible = capture_request(
                self.control,
                self.business,
                self.credentials,
                claims,
                idempotency_key,
                action,
                max_result_bytes,
                request_attempt,
            )
        except InvalidAgentCredential:
            return ActionResponse(
                status="invalid_credential",
                stage="admission",
                tool_attempt_id=request_attempt,
            )
        except ProposalConflict:
            return ActionResponse(
                status="conflict",
                stage="admission",
                tool_attempt_id=request_attempt,
            )
        except CaptureUnavailable, ValueError, RuntimeError, sqlite3.Error:
            return ActionResponse(
                status="unavailable",
                stage="admission",
                tool_attempt_id=request_attempt,
            )
        if not compatible:
            return self._observe_response(
                ActionResponse(
                    status="conflict",
                    stage="admission",
                    tool_attempt_id=request_attempt,
                )
            )
        if readiness is not None:
            try:
                available = readiness()
            except Exception:
                available = False
            if not available:
                return self._observe_response(
                    ActionResponse(
                        status="unavailable",
                        stage="admission",
                        tool_attempt_id=request_attempt,
                    )
                )
        return self._observe_response(
            self._execute_action(
                token,
                idempotency_key,
                action,
                max_result_bytes=max_result_bytes,
                tool_attempt_id=request_attempt,
            )
        )

    def _observe_response(self, response: ActionResponse) -> ActionResponse:
        try:
            record_prepared_response(self.control, response, now=self.credentials.clock())
            return response
        except ValueError, RuntimeError, sqlite3.Error:
            # Effects may already exist. Missing response evidence must stop fresh retries.
            return ActionResponse(
                status="outcome_unknown",
                stage=response.stage,
                tool_attempt_id=response.tool_attempt_id,
                operation_id=response.operation_id,
                decision_id=response.decision_id,
                do_not_retry_as_new_operation=True,
            )

    def _execute_action(
        self,
        token: str,
        idempotency_key: Identifier,
        action: Action,
        *,
        max_result_bytes: PositiveCount,
        tool_attempt_id: Identifier,
    ) -> ActionResponse:
        """Return only a result that passed a fresh release and emission check."""
        request_attempt = tool_attempt_id
        prepared = None
        try:
            prepared = self._prepare(
                self.control,
                self.business,
                self.credentials,
                token,
                idempotency_key,
                _new_id(),
                action,
                max_result_bytes=max_result_bytes,
                request_attempt_id=request_attempt,
            )
            admitted = self._admit(
                self.control,
                self.business,
                self.credentials,
                token,
                prepared.proposal,
                self.workflows,
                self.risk_policy,
                self.snapshot,
                decision_id=_new_id(),
                tool_attempt_id=request_attempt,
                request_attempt_id=request_attempt,
            )
        except CaptureUnavailable:
            return ActionResponse(
                status="unavailable", stage="admission", tool_attempt_id=request_attempt
            )
        except InvalidAgentCredential:
            return ActionResponse(
                status="invalid_credential", stage="admission", tool_attempt_id=request_attempt
            )
        except ProposalConflict, AdmissionConflict:
            return ActionResponse(
                status="conflict", stage="admission", tool_attempt_id=request_attempt
            )
        except ApprovalRequired as challenge:
            return ActionResponse(
                status="approval_required",
                stage="admission",
                tool_attempt_id=request_attempt,
                operation_id=challenge.approval.operation_id,
                decision_id=challenge.decision.decision_id,
                approval_id=challenge.approval.approval_id,
                do_not_retry_as_new_operation=True,
            )
        except (
            ProposalUnavailable,
            AdmissionUnavailable,
            BudgetExceeded,
            BudgetUnavailable,
            ChallengeUnavailable,
            ProjectionDenied,
            ScopeChanged,
        ):
            return ActionResponse(
                status="denied", stage="admission", tool_attempt_id=request_attempt
            )
        except AdmissionCorrupt, ApprovalStateCorrupt:
            if prepared is None:
                return ActionResponse(
                    status="unavailable", stage="admission", tool_attempt_id=request_attempt
                )
            return ActionResponse(
                status="outcome_unknown",
                stage="admission",
                tool_attempt_id=request_attempt,
                operation_id=prepared.proposal.operation_id,
                do_not_retry_as_new_operation=True,
            )
        except ChallengeCorrupt, PolicyDrift, sqlite3.Error:
            return ActionResponse(
                status="unavailable", stage="admission", tool_attempt_id=request_attempt
            )
        operation_id = admitted.record.intent.proposal.operation_id
        decision = admitted.record.decision
        # Replay retains the original decision; this response belongs to the fresh transport.
        attempt_id = request_attempt
        try:
            with self.control.transaction() as connection:
                state = lookup_state_in(connection, operation_id)
            if state.status == "PENDING":
                state = self.dispatcher.dispatch(operation_id)
            elif state.status in ("IN_FLIGHT", "UNKNOWN"):
                state = self.dispatcher.reconcile(operation_id)
        except AdmissionCorrupt, ApprovalStateCorrupt, RecoveryConflict, sqlite3.Error:
            return ActionResponse(
                status="outcome_unknown",
                stage="execution",
                tool_attempt_id=attempt_id,
                operation_id=operation_id,
                decision_id=decision.decision_id,
                do_not_retry_as_new_operation=True,
            )
        if state.status != "TERMINAL":
            return ActionResponse(
                status="outcome_unknown",
                stage="execution",
                tool_attempt_id=attempt_id,
                operation_id=operation_id,
                decision_id=decision.decision_id,
                do_not_retry_as_new_operation=True,
            )
        if state.receipt.outcome == "FAILED_NO_EFFECT":
            return ActionResponse(
                status="denied",
                stage="execution",
                tool_attempt_id=attempt_id,
                operation_id=operation_id,
                decision_id=decision.decision_id,
                reason_codes=("failed_no_effect",),
                do_not_retry_as_new_operation=True,
            )
        try:
            authorized, _ = self._authorize_release(
                self.control,
                self.credentials,
                token,
                operation_id,
                self.workflows,
                self.risk_policy,
                self.snapshot,
                request_attempt_id=request_attempt,
            )
            if not isinstance(authorized, AuthorizedRelease):
                return authorized.model_copy(update={"tool_attempt_id": request_attempt})
            response, _ = self._emit_result(
                self.control,
                self.credentials,
                token,
                authorized.authorization_id,
                self.workflows,
                self.risk_policy,
                self.snapshot,
                request_attempt_id=request_attempt,
            )
            return response.model_copy(update={"tool_attempt_id": request_attempt})
        except InvalidAgentCredential:
            try:
                return record_unreleased_result(
                    self.control,
                    operation_id,
                    now=self.credentials.clock(),
                    request_attempt_id=request_attempt,
                ).model_copy(update={"tool_attempt_id": request_attempt})
            except (
                AdmissionCorrupt,
                ApprovalStateCorrupt,
                DisclosureCorrupt,
                CaptureUnavailable,
                ReleaseUnavailable,
                RecoveryConflict,
                sqlite3.Error,
            ):
                pass
        except (
            AdmissionCorrupt,
            ApprovalStateCorrupt,
            DisclosureCorrupt,
            CaptureUnavailable,
            ReleaseUnavailable,
            RecoveryConflict,
            sqlite3.Error,
        ):
            pass
        return ActionResponse(
            status="outcome_unknown",
            stage="result_release",
            tool_attempt_id=attempt_id,
            operation_id=operation_id,
            decision_id=decision.decision_id,
            do_not_retry_as_new_operation=True,
        )


class TaskActionOrchestrator(_ActionOrchestrator):
    """Trusted TASK_BOUND wiring over the shared recovery and release pipeline."""

    _prepare = staticmethod(prepare_task_proposal)
    _admit = staticmethod(admit_task_operation)
    _authorize_release = staticmethod(authorize_task_release)
    _emit_result = staticmethod(emit_task_result)

    def authenticate(self, token: str):
        return self.credentials.authenticate_task(token)

    def approval_status(self, token: str, approval_id: Identifier) -> str | None:
        claims = self.credentials.authenticate_task(token)
        with self.control.transaction() as connection:
            self.credentials.validate_task_in(token, connection, claims.task_id)
            approval = current_approval_in(connection, approval_id)
            if approval is None or approval.authority.task_id != claims.task_id:
                return None
            if self.credentials.clock() >= approval.expires_at and approval.status in {
                "PENDING",
                "APPROVED",
            }:
                return "EXPIRED"
            return approval.status
