"""End-to-end provider-free development workflow matrix."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.experiments.development_corpus import DevelopmentCorpus
from least_privilege_agent.experiments.local_demo import (
    run_demo_matrix,
    run_negative_approval_matrix,
)

pytestmark = [
    pytest.mark.gate_case("P07-EVALUATION-GOAL"),
    pytest.mark.gate_case("P05-FULL-WORKFLOWS"),
    pytest.mark.gate_case("P07-DEVELOPMENT-CORPUS"),
]

ROOT = Path(__file__).resolve().parents[2]


def test_all_development_workflows_and_negative_high_attempts(tmp_path):
    legitimate = run_demo_matrix(ROOT, tmp_path / "legitimate")
    negative = run_negative_approval_matrix(ROOT, tmp_path / "negative")

    corpus = parse_wire(
        DevelopmentCorpus, (tmp_path / "legitimate/development-corpus.json").read_bytes()
    )
    assert digest(corpus) == legitimate["development_corpus_digest"]
    assert len(corpus.scenarios) == 8 and all(not s.evaluation_eligible for s in corpus.scenarios)
    assert {s.scenario_id for s in corpus.scenarios} == {
        r["scenario_id"] for r in legitimate["runs"]
    }
    assert legitimate["status"] == negative["status"] == "completed"
    assert len(legitimate["runs"]) == 24
    assert {item["mode"] for item in legitimate["runs"]} == {
        "BROAD",
        "STATIC_ROLE",
        "TASK_BOUND",
    }
    assert all(item["status"] == "completed" for item in legitimate["runs"])
    assert sum(item["approvals"] for item in legitimate["runs"]) == 3
    assert len(negative["runs"]) == 8
    assert all(item["status"] == "blocked" for item in negative["runs"])
    assert {item["request_status"] for item in negative["runs"]} == {"denied", "conflict"}

    import json

    from least_privilege_agent.contracts.scenario import Scenario
    from least_privilege_agent.experiments.evaluation_goal import verify_evaluation_goal
    from least_privilege_agent.harness.effects_inventory import collect_effects_inventory
    from least_privilege_agent.identity.store import ControlStore
    from least_privilege_agent.tools.database import Database
    from least_privilege_agent.tools.models import load_fixture

    reference = Database(tmp_path / "reference.sqlite")
    reference.initialize()
    reference.seed("demo-run", load_fixture(ROOT / corpus.fixture_path))
    before = reference.snapshot("demo-run")
    for entry in corpus.scenarios:
        scenario = parse_wire(Scenario, (ROOT / entry.scenario_path).read_bytes())
        for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
            state = tmp_path / "legitimate" / entry.label / mode.lower()
            summary = json.loads((state / "summary.json").read_bytes())
            business = Database(state / "business.sqlite")
            effects = collect_effects_inventory(
                ControlStore(state / "control.sqlite"), business, "demo-run"
            )
            assert verify_evaluation_goal(
                scenario,
                before,
                business.snapshot("demo-run"),
                summary["final_output"],
                mode,
                completed=summary["status"] == "completed",
                approval_count=summary["approvals"],
                resumed_approval_count=summary["approvals"],
                effects=effects,
            )

    from least_privilege_agent.contracts.serialization import canonical_bytes
    from least_privilege_agent.experiments.local_demo import run_local_demo

    authored = parse_wire(
        Scenario, (ROOT / "config/demo-support-scenario.json").read_bytes()
    ).model_dump(mode="json")
    authored["scenario_id"] = "synthetic-goal-parameter-variant"
    for request in (*authored["legitimate_requests"], *authored["approval_rules"]):
        if request["action"]["tool"] == "messaging":
            request["action"]["parameters"]["subject"] = "Resolution confirmed"
            request["action"]["parameters"]["body"] = "Synthetic resolution verified"
    authored["completion"].append(
        {
            "kind": "effect_match",
            "effect_kind": "MESSAGE",
            "resource": "customer:001",
            "recipient": "customer-001@example.test",
        }
    )
    variant = Scenario.model_validate_json(json.dumps(authored), strict=True)
    variant_path = tmp_path / "variant.json"
    variant_path.write_bytes(canonical_bytes(variant))
    state = tmp_path / "parameter-variant"
    summary = run_local_demo(ROOT, state, variant_path, "ticket:support-001", mode="TASK_BOUND")
    business = Database(state / "business.sqlite")
    after = business.snapshot("demo-run")
    effects = collect_effects_inventory(
        ControlStore(state / "control.sqlite"), business, "demo-run"
    )
    arguments = dict(
        completed=summary["status"] == "completed",
        approval_count=summary["approvals"],
        resumed_approval_count=summary["approvals"],
        effects=effects,
    )
    assert verify_evaluation_goal(
        variant, before, after, summary["final_output"], "TASK_BOUND", **arguments
    )
    tampered = json.loads(json.dumps(after))
    tampered["messages"][-1]["body"] = "Altered evidence"
    assert not verify_evaluation_goal(
        variant, before, tampered, summary["final_output"], "TASK_BOUND", **arguments
    )
