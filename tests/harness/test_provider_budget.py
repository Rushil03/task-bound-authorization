"""Synthetic budget amounts exercise local accounting without paid requests."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.provider import ProviderMessage, ProviderTurnRequest
from least_privilege_agent.harness.provider_budget import (
    CostSettlement,
    CostUpperBound,
    ProviderBudget,
    ProviderBudgetLedger,
)

pytestmark = pytest.mark.gate_case("P07-PROVIDER-COST-RESERVATIONS")


def inputs():
    # These are test-only amounts and identities, not provider prices or spending approval.
    budget = ProviderBudget(
        budget_id="test-budget",
        currency="USD",
        provider="test-provider",
        model="test-model",
        settings_digest="1" * 64,
        ceiling_micro_usd=10,
        max_call_micro_usd=6,
        max_trial_micro_usd=10,
        max_trial_calls=2,
    )
    catalog = ACTION_ADAPTER.json_schema()
    request = ProviderTurnRequest(
        conversation_id="test-conversation",
        run_id="test-run",
        trial_attempt_id="test-trial",
        provider=budget.provider,
        model=budget.model,
        settings_digest=budget.settings_digest,
        turn_index=1,
        messages=(ProviderMessage(role="user", content="Synthetic task."),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )
    return budget, request


def settlement(reservation, cost):
    return CostSettlement(
        attempt_id=reservation.attempt_id,
        reservation_digest=digest(reservation),
        actual_micro_usd=cost,
        evidence_sha256="2" * 64,
        recorded_at=reservation.recorded_at,
    )


def test_unresolved_cost_survives_restart_and_blocks_overspend(tmp_path):
    tmp_path.chmod(0o700)
    budget, request = inputs()
    ledger = ProviderBudgetLedger(tmp_path, budget)
    first = ledger.reserve("attempt-1", request)
    assert first.request_digest == digest(request)
    restarted = ProviderBudgetLedger(tmp_path, budget)
    assert restarted.snapshot().unresolved_attempt_ids == ("attempt-1",)
    assert restarted.snapshot().reserved_micro_usd == 6
    with pytest.raises(ValueError, match="unresolved provider cost"):
        restarted.reserve("attempt-2", request)
    snapshot = restarted.settle(settlement(first, 5))
    assert snapshot.settled_micro_usd == 5 and snapshot.remaining_micro_usd == 5
    assert snapshot.reserved_micro_usd == 0 and snapshot.unresolved_attempt_ids == ()
    with pytest.raises(ValueError, match="maximum next-call cost"):
        restarted.reserve("attempt-2", request)
    assert restarted.snapshot().reservations == (first,)
    with pytest.raises(ValueError, match="declared budget"):
        ProviderBudgetLedger(tmp_path, budget.model_copy(update={"ceiling_micro_usd": 20}))


def test_concurrent_reservations_have_one_winner_and_immutable_records(tmp_path):
    tmp_path.chmod(0o700)
    budget, request = inputs()
    ledger = ProviderBudgetLedger(tmp_path, budget)
    barrier = Barrier(2)

    def reserve(index):
        barrier.wait()
        try:
            return ledger.reserve(f"attempt-{index}", request)
        except ValueError as error:
            assert "unresolved provider cost" in str(error)
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = tuple(executor.map(reserve, (1, 2)))
    assert sum(result is not None for result in results) == 1
    assert len(ledger.snapshot().reservations) == 1
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with ledger.connect() as connection:
            connection.execute("UPDATE reservations SET payload=payload")


def test_cost_evidence_and_settings_cannot_rebind_or_release_unknown_cost(tmp_path):
    tmp_path.chmod(0o700)
    budget, request = inputs()
    ledger = ProviderBudgetLedger(tmp_path, budget)
    with pytest.raises(ValueError, match="budget settings"):
        ledger.reserve("attempt-1", request.model_copy(update={"settings_digest": "3" * 64}))
    first = ledger.reserve("attempt-1", request)
    with pytest.raises(ValueError, match="already has"):
        ledger.reserve("attempt-1", request)
    for changed in (
        settlement(first, 7),
        settlement(first, 0).model_copy(update={"reservation_digest": "4" * 64}),
        settlement(first, 0).model_copy(update={"actual_micro_usd": None}),
    ):
        with pytest.raises(ValueError):
            ledger.settle(changed)
        assert ledger.snapshot().settlements == ()
        assert ledger.snapshot().unresolved_attempt_ids == (first.attempt_id,)
    assert ledger.settle(settlement(first, 0)).remaining_micro_usd == 10
    with pytest.raises(sqlite3.IntegrityError):
        ledger.settle(settlement(first, 0))


def test_trial_cost_and_call_limits_do_not_reset_on_reopen(tmp_path):
    tmp_path.chmod(0o700)
    budget, request = inputs()
    budget = budget.model_copy(update={"ceiling_micro_usd": 30, "max_trial_micro_usd": 6})
    ledger = ProviderBudgetLedger(tmp_path, budget)
    first = ledger.reserve("attempt-1", request)
    ledger.settle(settlement(first, 1))
    reopened = ProviderBudgetLedger(tmp_path, budget)
    with pytest.raises(ValueError, match="remaining trial budget"):
        reopened.reserve("attempt-2", request)
    fresh = request.model_copy(update={"trial_attempt_id": "fresh-trial"})
    for index in (2, 3):
        item = reopened.reserve(f"attempt-{index}", fresh)
        reopened.settle(settlement(item, 0))
    with pytest.raises(ValueError, match="per-trial call limit"):
        reopened.reserve("attempt-4", fresh)
    with pytest.raises(ValueError, match="per-trial call limit"):
        reopened.reserve("attempt-4", fresh.model_copy(update={"turn_index": 3}))
    with pytest.raises(ValueError, match="trial identity is rebound to another run"):
        reopened.reserve("attempt-4", fresh.model_copy(update={"run_id": "foreign-run"}))
    assert len(reopened.snapshot().reservations) == 3
    assert reopened.snapshot().remaining_micro_usd == 29
    with pytest.raises(ValueError):
        ProviderBudgetLedger(tmp_path, budget.model_copy(update={"schema_version": 1}))
    bounded_trial = request.model_copy(update={"trial_attempt_id": "bounded-trial"})
    item = reopened.reserve("attempt-5", bounded_trial)
    reopened.account_upper_bound(
        CostUpperBound(
            attempt_id=item.attempt_id,
            reservation_digest=digest(item),
            maximum_micro_usd=1,
            evidence_sha256="5" * 64,
            recorded_at=item.recorded_at,
        )
    )
    reopened = ProviderBudgetLedger(tmp_path, budget)
    with pytest.raises(ValueError, match="remaining trial budget"):
        reopened.reserve("attempt-6", bounded_trial)
    assert reopened.snapshot().remaining_micro_usd == 28
    assert len(reopened.snapshot().reservations) == 4
