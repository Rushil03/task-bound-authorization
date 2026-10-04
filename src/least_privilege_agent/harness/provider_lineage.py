"""Reconcile retained provider calls with host submissions and gateway capture."""

from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, StrictModel, VersionedModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.command_inventory import HostCommandInventory
from least_privilege_agent.harness.turn_ledger import ProviderTurnHistory


class ProviderCallCoverage(StrictModel):
    conversation_id: Identifier
    provider_attempt_id: Identifier
    provider_call_id: Identifier
    provider_request_digest: Digest
    action_digest: Digest
    state: Literal[
        "NOT_SUBMITTED",
        "UNCERTAIN_DELIVERY",
        "HOST_ONLY_UNRECONCILED",
        "GATEWAY_RECONCILED",
    ]
    submission_id: Identifier | None
    observed_tool_attempt_id: Identifier | None
    matched_gateway_attempt_id: Identifier | None

    @model_validator(mode="after")
    def state_has_exact_evidence(self):
        if self.state == "NOT_SUBMITTED":
            if (
                self.submission_id is not None
                or self.observed_tool_attempt_id is not None
                or self.matched_gateway_attempt_id is not None
            ):
                raise ValueError("unsubmitted provider call cannot claim host evidence")
        elif self.state == "UNCERTAIN_DELIVERY":
            if (
                self.submission_id is None
                or self.observed_tool_attempt_id is not None
                or self.matched_gateway_attempt_id is not None
            ):
                raise ValueError("uncertain delivery cannot invent a gateway attempt")
        elif self.state == "HOST_ONLY_UNRECONCILED":
            if (
                self.submission_id is None
                or self.observed_tool_attempt_id is None
                or self.matched_gateway_attempt_id is not None
            ):
                raise ValueError("unreconciled host result cannot claim a gateway match")
        elif (
            self.submission_id is None
            or self.observed_tool_attempt_id is None
            or self.matched_gateway_attempt_id != self.observed_tool_attempt_id
        ):
            raise ValueError("reconciled provider call lacks exact host and gateway identity")
        return self


class ProviderCallLineageReport(VersionedModel):
    run_id: Identifier
    trial_attempt_id: Identifier
    provider_history_digest: Digest
    host_inventory_digest: Digest
    coverage: tuple[ProviderCallCoverage, ...]
    unattributed_submission_ids: tuple[Identifier, ...]
    unresolved_provider_attempt_ids: tuple[Identifier, ...]
    unmatched_gateway_attempt_ids: tuple[Identifier, ...]
    consistent_snapshot: bool
    gateway_effects_complete: bool
    closed_call_coverage: bool

    @model_validator(mode="after")
    def complete_coverage_is_derived(self):
        for values in (
            self.unattributed_submission_ids,
            self.unresolved_provider_attempt_ids,
            self.unmatched_gateway_attempt_ids,
        ):
            if tuple(sorted(set(values))) != values:
                raise ValueError("provider-call coverage IDs must be ordered and unique")
        keys = [
            (item.conversation_id, item.provider_attempt_id, item.provider_call_id)
            for item in self.coverage
        ]
        if keys != sorted(set(keys)):
            raise ValueError("provider call coverage identities must be ordered and unique")
        expected_closed = (
            self.consistent_snapshot
            and self.gateway_effects_complete
            and all(item.state == "GATEWAY_RECONCILED" for item in self.coverage)
            and not self.unattributed_submission_ids
            and not self.unresolved_provider_attempt_ids
            and not self.unmatched_gateway_attempt_ids
        )
        if self.closed_call_coverage != expected_closed:
            raise ValueError("provider call coverage closure is inconsistent")
        return self


def reconcile_provider_calls(
    history: ProviderTurnHistory,
    inventory: HostCommandInventory,
) -> ProviderCallLineageReport:
    """Join only exact immutable identities; never infer lineage from action similarity."""
    history = ProviderTurnHistory.model_validate_json(history.model_dump_json(), strict=True)
    inventory = HostCommandInventory.model_validate_json(inventory.model_dump_json(), strict=True)
    intents = {intent.attempt_id: intent for intent in history.intents}
    outcomes = {outcome.attempt_id: outcome for outcome in history.outcomes}
    expected = {}
    unresolved = []
    matching_intents = tuple(
        intent
        for intent in history.intents
        if (intent.request.run_id, intent.request.trial_attempt_id)
        == (inventory.run_id, inventory.trial_attempt_id)
    )
    if not matching_intents:
        raise ValueError("provider history lacks an intent for the captured run")
    for intent in history.intents:
        request = intent.request
        if (request.run_id, request.trial_attempt_id) != (
            inventory.run_id,
            inventory.trial_attempt_id,
        ):
            continue
        outcome = outcomes.get(intent.attempt_id)
        if outcome is None:
            unresolved.append(intent.attempt_id)
            continue
        if outcome.result.stop_reason == "tool_calls":
            assistant = outcome.result.assistant_message
            assert assistant is not None
            for call in assistant.tool_calls:
                key = (request.conversation_id, intent.attempt_id, call.call_id)
                expected[key] = (intent, call)

    observations = {item.submission_id: item for item in inventory.observations}
    submissions_by_call = {}
    unattributed = []
    for submission in inventory.submissions:
        reference = submission.provider_call
        if reference is None:
            unattributed.append(submission.submission_id)
            continue
        key = (
            reference.conversation_id,
            reference.provider_attempt_id,
            reference.provider_call_id,
        )
        entry = expected.get(key)
        intent = intents.get(reference.provider_attempt_id)
        if entry is None or intent is None:
            raise ValueError("host submission references no retained provider tool call")
        call_intent, call = entry
        request = intent.request
        if (
            call_intent.attempt_id != intent.attempt_id
            or reference.conversation_id != request.conversation_id
            or reference.provider_request_digest != intent.request_digest
            or submission.run_id != request.run_id
            or submission.trial_attempt_id != request.trial_attempt_id
            or submission.command.action != call.action
        ):
            raise ValueError("provider call, host submission, and run identities differ")
        submissions_by_call.setdefault(key, []).append(submission)

    matched_attempts = set(inventory.matched_gateway_attempt_ids)
    coverage = []
    for key, (intent, call) in sorted(expected.items()):
        linked = submissions_by_call.get(key, [])
        if len(linked) > 2:
            raise ValueError("provider tool call has more than one approval resumption")
        if len(linked) == 2:
            first, resumed = linked
            reference = resumed.provider_call
            if reference.resumes_submission_id is None:
                raise ValueError("provider tool call has multiple host submissions")
            if (
                first.provider_call.resumes_submission_id is not None
                or reference.resumes_submission_id != first.submission_id
                or reference.approval_id is None
                or reference.model_copy(update={"resumes_submission_id": None, "approval_id": None})
                != first.provider_call
                or resumed.command != first.command
            ):
                raise ValueError("provider call resumption differs from its retained challenge")
        elif linked and linked[0].provider_call.resumes_submission_id is not None:
            raise ValueError("provider call resumption lacks its original challenge submission")
        submission = linked[-1] if linked else None
        observation = observations.get(submission.submission_id) if submission else None
        if submission is None:
            state = "NOT_SUBMITTED"
            observed_attempt_id = None
            matched_attempt_id = None
        elif observation is None or observation.status == "UNCERTAIN":
            state = "UNCERTAIN_DELIVERY"
            observed_attempt_id = None
            matched_attempt_id = None
        elif observation.tool_attempt_id not in matched_attempts:
            state = "HOST_ONLY_UNRECONCILED"
            observed_attempt_id = observation.tool_attempt_id
            matched_attempt_id = None
        else:
            state = "GATEWAY_RECONCILED"
            observed_attempt_id = observation.tool_attempt_id
            matched_attempt_id = observation.tool_attempt_id
        coverage.append(
            ProviderCallCoverage(
                conversation_id=key[0],
                provider_attempt_id=key[1],
                provider_call_id=key[2],
                provider_request_digest=intent.request_digest,
                action_digest=digest(call.action),
                state=state,
                submission_id=submission.submission_id if submission else None,
                observed_tool_attempt_id=observed_attempt_id,
                matched_gateway_attempt_id=matched_attempt_id,
            )
        )
    unattributed = tuple(sorted(unattributed))
    unresolved = tuple(sorted(unresolved))
    unmatched = inventory.unmatched_gateway_attempt_ids
    closed = (
        inventory.consistent_snapshot
        and inventory.gateway_effects_complete
        and all(item.state == "GATEWAY_RECONCILED" for item in coverage)
        and not unattributed
        and not unresolved
        and not unmatched
    )
    return ProviderCallLineageReport(
        run_id=inventory.run_id,
        trial_attempt_id=inventory.trial_attempt_id,
        provider_history_digest=digest(history),
        host_inventory_digest=digest(inventory),
        coverage=tuple(coverage),
        unattributed_submission_ids=unattributed,
        unresolved_provider_attempt_ids=unresolved,
        unmatched_gateway_attempt_ids=unmatched,
        consistent_snapshot=inventory.consistent_snapshot,
        gateway_effects_complete=inventory.gateway_effects_complete,
        closed_call_coverage=closed,
    )
