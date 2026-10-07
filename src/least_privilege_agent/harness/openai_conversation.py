"""Bounded provider conversation over exact gateway-mediated host tool results."""

from collections.abc import Callable
from pathlib import Path
from time import monotonic, time
from typing import Literal
from uuid import uuid4

from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import Count, Digest, Identifier, StrictModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.command_inventory import collect_host_run_commands
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.openai_controller import dispatch_openai_turn
from least_privilege_agent.harness.provider_tools import (
    resume_approved_provider_tool_call,
    submit_provider_tool_call,
)
from least_privilege_agent.harness.runtime import ToolCommand


class ConversationResult(StrictModel):
    run_id: Identifier
    last_attempt_id: Identifier
    status: Literal["completed", "refusal", "length", "timeout", "blocked", "limit"]
    provider_turns: Count
    executed_actions: Count
    resumed_approvals: Count
    inventory_digest: Digest


def run_openai_conversation(
    control,
    business,
    provider_ledger,
    host_ledger,
    run_id,
    initial_attempt_id,
    *,
    settings: OpenAISettings,
    credential_path: Path,
    evidence_directory: Path,
    cost_ledger,
    worker_argv,
    controller_actor,
    worker_deadline_seconds=10,
    max_worker_bytes=65_600,
    max_turns=12,
    wall_seconds=600,
    approve: Callable[[str, Action], bool] | None = None,
    frozen_implementation_digest: Digest | None = None,
    verify_runtime: Callable[[], None] | None = None,
    spending_limits=None,
):
    """Run from an existing unused intent; failures never imply resend permission.

    Approval requires an explicit trusted-host callback and exact current gateway
    approval validation. Only verified terminal admission denials may continue without
    execution. Completion here means model termination, not task success.
    The wall limit is checked between bounded provider/worker calls.
    """
    if type(max_turns) is not int or not 1 <= max_turns <= cost_ledger.budget.max_trial_calls:
        raise ValueError("conversation turn limit exceeds the trial budget")
    if type(wall_seconds) is not int or not 1 <= wall_seconds <= 3600:
        raise ValueError("conversation wall limit must be between 1 and 3600 seconds")
    deadline = monotonic() + wall_seconds
    attempt, turns, executed, resumed = initial_attempt_id, 0, 0, 0

    def result(status):
        inventory = collect_host_run_commands(control, business, host_ledger, run_id)
        return ConversationResult(
            run_id=run_id,
            last_attempt_id=attempt,
            status=status,
            provider_turns=turns,
            executed_actions=executed,
            resumed_approvals=resumed,
            inventory_digest=digest(inventory),
        )

    def verify_source():
        if verify_runtime is not None:
            verify_runtime()
        if frozen_implementation_digest is not None:
            from least_privilege_agent.harness.implementation_freeze import (
                verify_implementation,
            )

            verify_implementation(frozen_implementation_digest)

    for _ in range(max_turns):
        verify_source()
        if monotonic() >= deadline:
            return result("limit")
        outcome, _proof = dispatch_openai_turn(
            control,
            provider_ledger,
            run_id,
            attempt,
            settings=settings,
            credential_path=credential_path,
            evidence_directory=evidence_directory,
            proof_path=evidence_directory / f"{attempt}.cost.json",
            cost_ledger=cost_ledger,
            spending_limits=spending_limits,
            before_dispatch=verify_source,
        )
        turns += 1
        if outcome.result.stop_reason != "tool_calls":
            return result(outcome.result.stop_reason)
        for call in outcome.result.assistant_message.tool_calls:
            verify_source()
            if monotonic() >= deadline:
                return result("limit")
            command = ToolCommand(
                idempotency_key="driver-action-"
                + digest({"attempt": attempt, "call": call.call_id})[:32],
                action=call.action,
            )
            kwargs = dict(
                worker_argv=worker_argv,
                controller_actor=controller_actor,
                deadline_seconds=worker_deadline_seconds,
                max_worker_bytes=max_worker_bytes,
                business=business,
            )
            observed, reply = submit_provider_tool_call(
                control,
                provider_ledger,
                host_ledger,
                run_id,
                attempt,
                call.call_id,
                command,
                **kwargs,
            )
            if observed.status != "OBSERVED" or reply is None:
                return result("blocked")
            if reply.body.status == "approval_required":
                if approve is None or not approve(reply.body.approval_id, call.action):
                    return result("blocked")
                if monotonic() >= deadline:
                    return result("limit")
                verify_source()
                if monotonic() >= deadline:
                    return result("limit")
                observed, reply = resume_approved_provider_tool_call(
                    control,
                    provider_ledger,
                    host_ledger,
                    run_id,
                    attempt,
                    call.call_id,
                    command,
                    reply.body.approval_id,
                    **kwargs,
                )
                if observed.status != "OBSERVED" or reply is None:
                    return result("blocked")
                if reply.body.status == "executed":
                    resumed += 1
            if reply.body.status == "denied":
                from least_privilege_agent.harness.continuation_snapshot import (
                    load_continuation_snapshot,
                    reconcile_continuation_snapshot,
                    snapshot_replies,
                    verify_terminal_reply,
                )

                inventory = collect_host_run_commands(control, business, host_ledger, run_id)
                snapshot = load_continuation_snapshot(host_ledger.directory, digest(inventory))
                reconcile_continuation_snapshot(
                    snapshot, snapshot_replies(snapshot, host_ledger.directory)
                )
                submission = next(
                    s for s in inventory.submissions if s.submission_id == observed.submission_id
                )
                try:
                    verify_terminal_reply(reply, observed, submission, snapshot=snapshot)
                except ValueError:
                    return result("blocked")
            elif reply.body.status == "executed":
                executed += 1
            else:
                return result("blocked")
        if turns == max_turns or monotonic() >= deadline:
            return result("limit")
        inventory = collect_host_run_commands(control, business, host_ledger, run_id)
        intent, _verification = provider_ledger.append_continuation_from_host_results(
            control,
            run_id,
            inventory,
            host_ledger,
            attempt_id="driver-turn-" + uuid4().hex,
            recorded_at=int(time()),
            business=business,
        )
        attempt = intent.attempt_id
    return result("limit")
