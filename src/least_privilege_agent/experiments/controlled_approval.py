"""Policy-independent synthetic approval decisions over exact requests."""

from typing import Literal

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Identifier, StrictModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire


class ControlledDecision(StrictModel):
    decision: Literal["APPROVED", "REJECTED"]
    label: Identifier
    synthetic_wait_seconds: Literal[0] = 0


def decide_controlled_approval(scenario: Scenario, action: Action) -> ControlledDecision:
    """Reject unmatched requests; never infer approval from the gateway's decision."""
    scenario = parse_wire(Scenario, canonical_bytes(scenario))
    action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
    requested = canonical_bytes(action)
    for rule in scenario.approval_rules:
        if requested == canonical_bytes(rule.action):
            return ControlledDecision(decision=rule.decision, label=rule.label)
    return ControlledDecision(decision="REJECTED", label="unmatched_request")
