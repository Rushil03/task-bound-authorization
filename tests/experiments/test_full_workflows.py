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
