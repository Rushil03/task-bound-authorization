"""Private proof records binding a proposed provider continuation to host results."""

from pydantic import model_validator

from least_privilege_agent.contracts.base import (
    Digest,
    Epoch,
    Identifier,
    StrictModel,
    VersionedModel,
)


class ProviderToolResultBinding(StrictModel):
    provider_attempt_id: Identifier
    provider_call_id: Identifier
    submission_id: Identifier
    tool_attempt_id: Identifier
    worker_reply_digest: Digest
    tool_message_digest: Digest


class ProviderDispatchClaim(VersionedModel):
    attempt_id: Identifier
    request_digest: Digest
    claimed_at: Epoch


class ProviderContinuationVerification(VersionedModel):
    conversation_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    prior_provider_attempt_id: Identifier
    continuation_request_digest: Digest
    host_inventory_digest: Digest
    result_bindings: tuple[ProviderToolResultBinding, ...]

    @model_validator(mode="after")
    def complete_call_bindings(self):
        call_ids = [item.provider_call_id for item in self.result_bindings]
        if not call_ids or len(set(call_ids)) != len(call_ids):
            raise ValueError("provider continuation needs one unique binding per tool call")
        if call_ids != sorted(call_ids):
            raise ValueError("provider continuation bindings must be ordered by call identity")
        if any(
            item.provider_attempt_id != self.prior_provider_attempt_id
            for item in self.result_bindings
        ):
            raise ValueError("provider continuation binding has a different prior attempt")
        return self
