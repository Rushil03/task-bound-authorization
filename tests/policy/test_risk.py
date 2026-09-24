"""The authored risk table must classify every registered action exactly once."""

from pathlib import Path

import pytest
import yaml

from least_privilege_agent.contracts.actions import ACTION_CATALOG
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.policy.risk import RiskPolicyError, load_risk_policy, parse_risk_policy

pytestmark = pytest.mark.gate_case("P04-RISK")
ROOT = Path(__file__).parents[2]
READ = {
    "read_ticket",
    "read_customer",
    "search_tickets",
    "search_customers",
    "read_employee",
    "read_payroll",
    "search_employees",
    "read_invoice",
    "read_vendor",
    "read_identity",
    "read_file",
    "list_files",
}
WRITE = {
    "update_ticket",
    "update_onboarding",
    "update_payroll",
    "update_invoice_status",
    "write_file",
}
SENSITIVITIES = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")


@pytest.fixture
def policy():
    return load_risk_policy(ROOT / "config/risk_policy.yaml")


def expected_risk(name, sensitivity):
    if name in READ:
        return dict(zip(SENSITIVITIES, ("LOW", "LOW", "MEDIUM", "HIGH"), strict=True))[sensitivity]
    if name in WRITE:
        return dict(zip(SENSITIVITIES, ("MEDIUM", "MEDIUM", "HIGH", "CRITICAL"), strict=True))[
            sensitivity
        ]
    if name == "send_internal":
        return "HIGH" if sensitivity == "RESTRICTED" else "MEDIUM"
    if name == "send_external":
        return "HIGH"
    if name in ("delete_file", "revoke_role", "reset_password"):
        return "CRITICAL" if sensitivity in ("CONFIDENTIAL", "RESTRICTED") else "HIGH"
    if name in ("approve_invoice", "grant_role"):
        return "CRITICAL" if sensitivity == "RESTRICTED" else "HIGH"
    if name == "create_payment":
        return "CRITICAL"
    raise AssertionError(f"unclassified test action {name}")


@pytest.mark.parametrize("tool,name", sorted(ACTION_CATALOG))
@pytest.mark.parametrize("sensitivity", SENSITIVITIES)
def test_complete_truth_table(policy, tool, name, sensitivity):
    action = ActionKey(tool=tool, action=name)
    role_class = "ordinary" if name in ("grant_role", "revoke_role") else None
    result = policy.assess(action, (sensitivity,), role_class=role_class)
    assert result.risk == expected_risk(name, sensitivity)
    assert result.triggered_rules
    if name in ("approve_invoice", "grant_role", "delete_file"):
        assert "sensitive_write" not in result.triggered_rules


def test_privileged_role_changes_are_critical(policy):
    for name in ("grant_role", "revoke_role"):
        result = policy.assess(
            ActionKey(tool="iam", action=name), ("PUBLIC",), role_class="privileged"
        )
        assert result.risk == "CRITICAL"


def test_missing_or_untrusted_inputs_fail_closed(policy):
    action = ActionKey(tool="crm", action="read_ticket")
    for sensitivities in ((), ("UNKNOWN",), ("PUBLIC", "UNKNOWN")):
        with pytest.raises(RiskPolicyError):
            policy.assess(action, sensitivities)
    with pytest.raises(RiskPolicyError):
        policy.assess(ActionKey(tool="iam", action="grant_role"), ("INTERNAL",))
    with pytest.raises(RiskPolicyError):
        policy.assess(action, ("PUBLIC",), role_class="ordinary")


@pytest.mark.parametrize("change", ["missing", "duplicate", "wrong-family", "bulk", "near-budget"])
def test_invalid_policy_prevents_loading(change):
    data = yaml.safe_load((ROOT / "config/risk_policy.yaml").read_text())
    if change == "missing":
        data["rules"].pop()
    elif change == "duplicate":
        data["rules"][0] = data["rules"][1]
    elif change == "wrong-family":
        data["rules"][0]["family"] = "payment"
    elif change == "bulk":
        data["modifiers"]["bulk_enabled"] = True
    else:
        data["modifiers"]["near_budget_enabled"] = True
    with pytest.raises(RiskPolicyError):
        parse_risk_policy(yaml.safe_dump(data).encode())


def test_duplicate_keys_and_aliases_are_rejected():
    data = (ROOT / "config/risk_policy.yaml").read_bytes()
    with pytest.raises(RiskPolicyError):
        parse_risk_policy(data + b"\nversion: 2\n")
    with pytest.raises(RiskPolicyError):
        parse_risk_policy(data.replace(b"bulk_enabled: false", b"bulk_enabled: &disabled false"))


def test_unchecked_policy_copy_cannot_change_a_risk_family(policy):
    forged = policy.rules[0].model_copy(update={"family": "payment"})
    altered = policy.model_copy(update={"rules": (forged, *policy.rules[1:])})
    with pytest.raises(RiskPolicyError):
        altered.assess(forged.action, ("PUBLIC",))
