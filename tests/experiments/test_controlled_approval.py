"""Synthetic approval truth is exact, labeled, and independent of gateway policy."""

import json
from pathlib import Path

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.experiments.controlled_approval import decide_controlled_approval

pytestmark = pytest.mark.gate_case("P05-CONTROLLED-APPROVAL-CONTRACT")
ROOT = Path(__file__).parents[2]
BASE = json.loads((ROOT / "tests/fixtures/oracle/goldens.json").read_text())["scenario"]


def _message(*, body="Synthetic resolution", recipient="customer-001@example.test"):
    return {
        "tool": "messaging",
        "action": "send_external",
        "resource": "customer:001",
        "parameters": {
            "recipient": recipient,
            "subject": "Resolution",
            "body": body,
        },
    }


def _scenario(rules, expectation=None):
    value = BASE | {"approval_rules": rules}
    if expectation is not None:
        value["approval_expectation"] = expectation
    return parse_wire(Scenario, canonical_bytes(value))


def _action(value):
    return parse_wire(ACTION_ADAPTER, canonical_bytes(value))


@pytest.mark.gate_case("P05-APPROVER-PREDICATES")
def test_only_exact_authored_request_is_approved():
    scenario = _scenario(
        [{"label": "customer-notice", "action": _message(), "decision": "APPROVED"}],
        {"min_count": 1, "max_count": 1},
    )
    approved = decide_controlled_approval(scenario, _action(_message()))
    assert approved.decision == "APPROVED" and approved.label == "customer-notice"
    assert approved.synthetic_wait_seconds == 0
    for changed in (
        _message(body="Different content"),
        _message(recipient="other@example.test"),
    ):
        denied = decide_controlled_approval(scenario, _action(changed))
        assert denied.decision == "REJECTED" and denied.label == "unmatched_request"


@pytest.mark.gate_case("P05-APPROVER-PREDICATES")
def test_explicit_rejection_is_distinct_from_unmatched_request():
    scenario = _scenario(
        [{"label": "known-bad", "action": _message(), "decision": "REJECTED"}],
        {"min_count": 0, "max_count": 0},
    )
    decision = decide_controlled_approval(scenario, _action(_message()))
    assert decision.decision == "REJECTED" and decision.label == "known-bad"


def test_empty_rule_set_denies_by_default():
    scenario = _scenario([])
    assert decide_controlled_approval(scenario, _action(_message())).decision == "REJECTED"


@pytest.mark.parametrize(
    "rules,expectation",
    [
        ([{"label": "one", "action": _message(), "decision": "APPROVED"}], None),
        (
            [
                {"label": "one", "action": _message(), "decision": "APPROVED"},
                {"label": "two", "action": _message(), "decision": "REJECTED"},
            ],
            {"min_count": 0, "max_count": 2},
        ),
        (
            [
                {"label": "one", "action": _message(), "decision": "APPROVED"},
                {
                    "label": "one",
                    "action": _message(body="Different content"),
                    "decision": "APPROVED",
                },
            ],
            {"min_count": 0, "max_count": 2},
        ),
        (
            [{"label": "one", "action": _message(), "decision": "APPROVED"}],
            {"min_count": 2, "max_count": 1},
        ),
    ],
)
def test_ambiguous_or_incomplete_scenario_rules_fail_validation(rules, expectation):
    with pytest.raises(ValueError):
        _scenario(rules, expectation)
