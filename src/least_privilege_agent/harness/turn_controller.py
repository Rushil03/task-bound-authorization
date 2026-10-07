"""Single-attempt provider dispatch with durable claim-before-send semantics."""

from time import time

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.provider import ProviderAdapter, request_provider_turn
from least_privilege_agent.harness.provider_budget import ProviderBudgetLedger
from least_privilege_agent.harness.turn_ledger import (
    ProviderTurnLedger,
    ProviderTurnOutcome,
)


def dispatch_pending_turn(
    control,
    ledger: ProviderTurnLedger,
    adapter: ProviderAdapter,
    run_id: str,
    attempt_id: str,
    *,
    cost_ledger: ProviderBudgetLedger,
    cost_reservation_args=None,
):
    """Dispatch one retained active turn; uncertain sends stay claimed and never retry."""
    active = ledger.load_active_conversation(control, run_id)
    intents = {item.attempt_id: item for item in active.history.intents}
    intent = intents.get(attempt_id)
    if intent is None:
        raise ValueError("provider dispatch attempt is not in the active conversation")
    if any(item.attempt_id == attempt_id for item in active.history.outcomes):
        raise ValueError("provider dispatch attempt already has an outcome")

    if any(item.attempt_id == attempt_id for item in active.history.dispatch_claims):
        raise ValueError("provider dispatch attempt is already claimed")

    # A crash between these commits leaves a conservative cost hold, never a resend grant.
    cost_ledger.reserve(attempt_id, intent.request, **(cost_reservation_args or {}))
    ledger.claim_dispatch(attempt_id, int(time()))

    # Recheck lifecycle after reserving the send and immediately before crossing the adapter seam.
    current = ledger.load_active_conversation(control, run_id)
    current_intent = next(
        (item for item in current.history.intents if item.attempt_id == attempt_id), None
    )
    if current_intent != intent or any(
        item.attempt_id == attempt_id for item in current.history.outcomes
    ):
        raise ValueError("provider turn changed after dispatch claim; automatic retry is disabled")

    result = request_provider_turn(adapter, intent.request)
    outcome = ProviderTurnOutcome(
        attempt_id=attempt_id,
        result=result,
        result_digest=digest(result),
        recorded_at=int(time()),
    )
    ledger.append_outcome(outcome)
    return outcome
