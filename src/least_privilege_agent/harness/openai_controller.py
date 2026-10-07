"""Durable single-turn OpenAI dispatch and exact-outcome maximum-cost accounting."""

from pathlib import Path

from least_privilege_agent.harness.openai_adapter import (
    OpenAIAdapter,
    OpenAIResponseFailure,
    OpenAISettings,
    load_api_key,
    responses_payload,
)
from least_privilege_agent.harness.openai_cost_bound import account_response_bound
from least_privilege_agent.harness.provider_budget import ProviderBudgetLedger
from least_privilege_agent.harness.turn_controller import dispatch_pending_turn
from least_privilege_agent.harness.turn_ledger import ProviderTurnLedger


def dispatch_openai_turn(
    control,
    ledger: ProviderTurnLedger,
    run_id: str,
    attempt_id: str,
    *,
    settings: OpenAISettings,
    credential_path: Path,
    evidence_directory: Path,
    proof_path: Path,
    cost_ledger: ProviderBudgetLedger,
    spending_limits=None,
    before_dispatch=None,
):
    """Send once; any failure preserves dispatch custody and conservative cost holds.

    A retained outcome whose accounting fails must be reconciled from its private
    response, never resent. This function does not execute proposed tools.
    """
    active = ledger.load_active_conversation(control, run_id)
    intent = next((item for item in active.history.intents if item.attempt_id == attempt_id), None)
    if intent is None:
        raise ValueError("OpenAI attempt lacks an active retained intent")
    # Fail local configuration before reserving or claiming a potentially billable send.
    responses_payload(settings, intent.request)
    adapter = OpenAIAdapter(settings, load_api_key(credential_path), evidence_directory)
    reservation_args = None
    if spending_limits is not None:
        if any(
            i.attempt_id == attempt_id
            for i in (*active.history.outcomes, *active.history.dispatch_claims)
        ):
            raise ValueError(
                "provider attempt already dispatched; token recount and retry disabled"
            )
        input_tokens, count_sha = adapter.count_input_tokens(intent.request)
        reservation_args = dict(
            spending_limits=spending_limits,
            input_tokens=input_tokens,
            max_output_tokens=settings.max_output_tokens,
            token_count_sha256=count_sha,
        )
    if before_dispatch is not None:
        before_dispatch()
    try:
        outcome = dispatch_pending_turn(
            control,
            ledger,
            adapter,
            run_id,
            attempt_id,
            cost_ledger=cost_ledger,
            cost_reservation_args=reservation_args,
        )
    except OpenAIResponseFailure as failure:
        from least_privilege_agent.harness.provider_failure_artifact import publish_provider_failure

        publish_provider_failure(
            ledger, attempt_id, failure, evidence_directory / f"{attempt_id}.failure.json"
        )
        raise
    if adapter.last_response_path is None or adapter.last_response_sha256 is None:
        raise ValueError("OpenAI outcome lacks retained raw response custody")
    proof = account_response_bound(
        cost_ledger,
        attempt_id,
        settings,
        intent.request,
        adapter.last_response_path,
        adapter.last_response_sha256,
        proof_path,
        expected_result=outcome.result,
    )
    return outcome, proof


def main(argv=None):
    """Dispatch an already prepared intent; never implicitly create or retry one."""
    import argparse
    import json
    import os

    from least_privilege_agent.harness.provider_budget import ProviderBudget
    from least_privilege_agent.identity.store import ControlStore
    from least_privilege_agent.raw_artifacts.json import read_json_artifact

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--ledger-directory", type=Path, required=True)
    parser.add_argument("--cost-directory", type=Path, required=True)
    parser.add_argument("--budget", type=Path, required=True)
    parser.add_argument("--budget-sha256", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--credential", type=Path, required=True)
    parser.add_argument("--evidence-directory", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    args = parser.parse_args(argv)
    budget = read_json_artifact(
        ProviderBudget,
        args.budget,
        expected_sha256=args.budget_sha256,
        max_bytes=65_536,
        max_values=128,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    outcome, proof = dispatch_openai_turn(
        ControlStore(args.control),
        ProviderTurnLedger(args.ledger_directory),
        args.run_id,
        args.attempt_id,
        settings=OpenAISettings(),
        credential_path=args.credential,
        evidence_directory=args.evidence_directory,
        proof_path=args.proof,
        cost_ledger=ProviderBudgetLedger(args.cost_directory, budget),
    )
    print(
        json.dumps(
            {
                "attempt_id": outcome.attempt_id,
                "stop_reason": outcome.result.stop_reason,
                "maximum_micro_usd": proof.maximum_micro_usd,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
