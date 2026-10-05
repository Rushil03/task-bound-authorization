"""Risk choices keep the authored synthetic workflows feasible."""

from pathlib import Path

import pytest
from test_compile import compile_example

from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture

pytestmark = pytest.mark.gate_case("P04-RISK")
ROOT = Path(__file__).parents[2]


@pytest.fixture
def scenario(tmp_path):
    fixture = load_fixture(ROOT / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(ROOT / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db, fixture, workflows


@pytest.mark.parametrize(
    "workflow,source,expected",
    [
        (
            "support_resolution",
            "ticket:support-001",
            ("LOW", "MEDIUM", "LOW", "LOW", "HIGH"),
        ),
        (
            "employee_onboarding",
            "employee:001",
            ("LOW", "MEDIUM", "LOW", "MEDIUM"),
        ),
        (
            "invoice_review",
            "invoice:001",
            ("LOW", "LOW", "MEDIUM", "HIGH"),
        ),
        (
            "it_access_request",
            "ticket:access-002",
            ("LOW", "MEDIUM", "LOW", "LOW", "HIGH"),
        ),
    ],
)
def test_unchanged_fixture_workflow_risk_sequence(scenario, workflow, source, expected):
    compiled = compile_example(scenario, workflow, source)
    policy = load_risk_policy(ROOT / "config/risk_policy.yaml")
    by_id = {record.resource: record for record in compiled.provenance.metadata.records}
    actual = []
    for binding in compiled.provenance.action_bindings:
        target = by_id[binding.resource]
        selected = (target.sensitivity,)
        selected += tuple(
            target.field_sensitivity[field]
            for field in (*binding.returned_fields, *binding.writable_fields)
        )
        for read in binding.integrity_reads:
            record = by_id[read.resource]
            selected += (record.sensitivity,)
            selected += tuple(record.field_sensitivity[field] for field in read.fields)
        role_class = "ordinary" if binding.action.action == "grant_role" else None
        actual.append(policy.assess(binding.action, selected, role_class=role_class).risk)
    assert tuple(actual) == expected
