"""Authored workflow policy has explicit action-to-path and field bounds."""

import copy
from pathlib import Path

import pytest
import yaml

from least_privilege_agent.identity.workflows import (
    WorkflowCatalogError,
    load_workflow_catalog,
    parse_workflow_catalog,
)

pytestmark = pytest.mark.gate_case("P03-TASK-PROVENANCE")


@pytest.fixture
def policy_data():
    source = Path(__file__).parents[2] / "config/workflows.yaml"
    return yaml.safe_load(source.read_text())


def parsed(data):
    return parse_workflow_catalog(yaml.safe_dump(data, sort_keys=False).encode())


def test_authored_catalog_has_four_explicit_bounded_workflows():
    catalog = load_workflow_catalog(Path(__file__).parents[2] / "config/workflows.yaml")
    assert len(catalog.policies) == 4
    assert sum(len(policy.actions) for policy in catalog.policies) == 18
    assert len(catalog.catalog_hash) == 64
    access = catalog.policy("it_access_request")
    assert access.recipient == "none" and access.derive_requested_role
    assert access.allowed_requested_roles == ("analyst",)
    grant = next(rule for rule in access.actions if rule.action.action == "grant_role")
    assert grant.target == "identity" and grant.writable_fields == ("roles",)
    assert grant.returned_fields == ()
    assert access.limits.mutations >= 2
    close = next(rule for rule in access.actions if rule.action.action == "update_ticket")
    assert close.target == "source" and close.writable_fields == ("status",)
    invoice = catalog.policy("invoice_review")
    assert "create_payment" not in {rule.action.action for rule in invoice.actions}
    assert invoice.recipient == "none" and invoice.limits.messages == 0


@pytest.mark.parametrize(
    "change",
    [
        "duplicate-workflow",
        "duplicate-action",
        "wrong-target",
        "unknown-field",
        "read-without-fields",
        "write-with-returned",
        "missing-recipient",
        "wrong-role-selector",
        "duplicate-role",
        "excessive-ttl",
        "unknown-action",
        "invoice-payment",
        "it-one-mutation",
        "it-no-close",
        "it-no-ordinary-role",
        "it-duplicate-ordinary-role",
        "it-admin-role",
    ],
)
def test_invalid_policy_is_rejected(policy_data, change):
    data = copy.deepcopy(policy_data)
    support = data["policies"][0]
    if change == "duplicate-workflow":
        data["policies"][1]["workflow_id"] = "support_resolution"
    elif change == "duplicate-action":
        support["actions"].append(copy.deepcopy(support["actions"][0]))
    elif change == "wrong-target":
        support["actions"][0]["target"] = "customer"
    elif change == "unknown-field":
        support["actions"][0]["returned_fields"] = ["bank_reference"]
    elif change == "read-without-fields":
        support["actions"][0]["returned_fields"] = []
    elif change == "write-with-returned":
        support["actions"][1]["returned_fields"] = ["subject"]
    elif change == "missing-recipient":
        support["recipient"] = "none"
    elif change == "wrong-role-selector":
        support["derive_requested_role"] = True
    elif change == "duplicate-role":
        support["allowed_start_roles"].append("support")
    elif change == "excessive-ttl":
        support["ttl_seconds"] = 3601
    elif change == "invoice-payment":
        data["policies"][2]["actions"].append(
            {
                "action": {"tool": "finance", "action": "create_payment"},
                "target": "source",
                "writable_fields": ["status"],
            }
        )
    elif change == "it-one-mutation":
        data["policies"][3]["limits"]["mutations"] = 1
    elif change == "it-no-close":
        data["policies"][3]["actions"] = [
            rule
            for rule in data["policies"][3]["actions"]
            if rule["action"]["action"] != "update_ticket"
        ]
    elif change == "it-no-ordinary-role":
        data["policies"][3]["allowed_requested_roles"] = []
    elif change == "it-duplicate-ordinary-role":
        data["policies"][3]["allowed_requested_roles"] = ["analyst", "analyst"]
    elif change == "it-admin-role":
        data["policies"][3]["allowed_requested_roles"] = ["administrator"]
    else:
        support["actions"][0]["action"]["action"] = "unknown_action"
    with pytest.raises(WorkflowCatalogError):
        parsed(data)


@pytest.mark.parametrize(
    "raw",
    [
        b"schema_version: 1\nschema_version: 1\npolicies: []",
        b"schema_version: 1\npolicies: &p []\nother: *p",
        b"schema_version: 1\npolicies: !!python/object/apply:os.system ['true']",
        b"x" * 65537,
    ],
)
def test_ambiguous_or_oversized_yaml_rejected(raw):
    with pytest.raises(WorkflowCatalogError):
        parse_workflow_catalog(raw)


def test_policy_hash_ignores_workflow_and_action_declaration_order(policy_data):
    first = parsed(policy_data)
    policy_data["policies"].reverse()
    for policy in policy_data["policies"]:
        policy["actions"].reverse()
    assert parsed(policy_data).catalog_hash == first.catalog_hash
