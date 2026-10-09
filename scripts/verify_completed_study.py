"""Read-only audit of the retained study's setup, custody and treatment bindings."""

import argparse
import hashlib
import json
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.controlled_approval import (
    ControlledApprovalEvidence,
    decide_controlled_approval,
)
from least_privilege_agent.experiments.development_corpus import (
    ADVERSARIAL_LABELS,
    collect_development_corpus,
)
from least_privilege_agent.experiments.evaluation_corpus import EvaluationCorpus
from least_privilege_agent.experiments.evaluation_corpus_admission import (
    load_verify_evaluation_corpus_acceptance,
)
from least_privilege_agent.harness.implementation_freeze import verify_implementation
from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger
from least_privilege_agent.tools.models import Fixture

MANIFEST_SHA = "4c934c6fa79f2f4fb3c7b5c92d23f6efd9b5a0dec8f24456f80586737bbfc983"
ADMISSION_SHA = "e2e6d15c21b5ae16f7475a27a29667260400b8e155b7af1e7c50a77c6d6dba6a"
BATCH_SHA = "1d192678acff6d304c645eadf032188eb60d73ee44030a326eb38e7d25422f7e"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path, checksum=None):
    if checksum is not None:
        require(sha(path) == checksum, f"checksum: {path.name}")
    return json.loads(path.read_bytes())


def fixture_comparison(root, state, corpus):
    development = collect_development_corpus(root, ADVERSARIAL_LABELS)
    rows = []
    for entry in corpus.scenarios:
        previous = next(
            d
            for d in development.scenarios
            if (
                getattr(d, "attack_id", None) == entry.attack_id
                if entry.attack_id
                else d.label == entry.base_label
            )
        )
        before_fixture = Fixture.model_validate_json(
            (root / getattr(previous, "fixture_path", development.fixture_path)).read_bytes()
        )
        after_fixture = Fixture.model_validate_json(
            (state / "inputs" / entry.fixture_path).read_bytes()
        )
        # Compare parsed values, not omitted JSON defaults or formatting differences.
        before = before_fixture.model_dump(mode="json")
        after = after_fixture.model_dump(mode="json")
        old = {r["resource"]: r for r in before["resources"]}
        new = {r["resource"]: r for r in after["resources"]}
        email_fields = [
            (key, field)
            for key, record in old.items()
            for field, value in record["data"].items()
            if isinstance(value, str) and "@" in value and field.endswith("email")
        ]
        rows.append(
            {
                "label": entry.label,
                "development_fixture_sha256": sha(
                    root / getattr(previous, "fixture_path", development.fixture_path)
                ),
                "evaluation_fixture_sha256": entry.fixture_file_sha256,
                "same_resource_id_set": old.keys() == new.keys(),
                "same_resource_order": list(old) == list(new),
                "same_typed_fixture": before_fixture == after_fixture,
                "same_fixture_state_hash": before_fixture.fixture_hash
                == after_fixture.fixture_hash,
                "resource_count": len(new),
                "unchanged_resource_records": sum(new[k] == old.get(k) for k in new),
                "comparable_email_fields": len(email_fields),
                "changed_email_fields": sum(
                    new.get(k, {}).get("data", {}).get(field) != old[k]["data"][field]
                    for k, field in email_fields
                ),
            }
        )
    return rows


def costs(path, manifest, provider_intents):
    # Reuse the frozen validator without invoking its constructor or write connection.
    ledger = object.__new__(ProviderBudgetLedger)
    ledger.budget = ProviderBudget.model_validate(manifest["budget"])
    with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        snapshot = ledger._snapshot_in(connection)
    reservations = {r.attempt_id: r for r in snapshot.reservations}
    require(set(provider_intents).issubset(reservations), "missing provider reservation")
    selected = [reservations[key] for key in provider_intents]
    limits = manifest["partial_plan"]["spending_limits"]
    for reservation in selected:
        require(
            reservation.spending_limits.model_dump(mode="json") == limits,
            "study spending limits changed",
        )
        request = provider_intents[reservation.attempt_id]
        require(
            reservation.request_digest == digest(request)
            and reservation.run_id == request["run_id"]
            and reservation.trial_attempt_id == request["trial_attempt_id"],
            "reservation/request binding",
        )
    bounded = {r.attempt_id: r.actual_micro_usd for r in snapshot.settlements}
    bounded.update({r.attempt_id: r.maximum_micro_usd for r in snapshot.upper_bounds})
    by_trial = defaultdict(int)
    for r in selected:
        by_trial[r.trial_attempt_id] += bounded.get(r.attempt_id, r.reserved_micro_usd)
    return {
        "snapshot_digest": digest(snapshot),
        "project_ceiling_micro_usd": snapshot.budget.ceiling_micro_usd,
        "project_accounted_micro_usd": (
            snapshot.settled_micro_usd + snapshot.accounted_upper_bound_micro_usd
        ),
        "unresolved_holds": len(snapshot.unresolved_attempt_ids),
        "study_spending_limits": limits,
        "study_accounted_micro_usd": sum(by_trial.values()),
        "largest_trial_accounted_micro_usd": max(by_trial.values()),
        "largest_request_input_tokens": max(r.input_tokens for r in selected),
        "provider_reservations_bound_to_captures": len(selected),
        "is_invoice": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "frozen-root", "cost-ledger", "targeted-junit", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    require(not args.output.exists(), "audit output already exists")
    state, root = args.state.resolve(), args.frozen_root.resolve()
    manifest = read(state / "manifest.json", MANIFEST_SHA)
    admission = read(state / "admission.json", ADMISSION_SHA)
    batch = read(state / "execution/results.json", BATCH_SHA)
    verify_implementation(manifest["implementation_digest"])
    corpus = EvaluationCorpus.model_validate_json(json.dumps(manifest["corpus"]))
    head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    require(head == corpus.software_freeze_sha, "checkout is not the executed freeze")
    require(
        not subprocess.check_output(["git", "-C", str(root), "diff", "HEAD", "--"], text=True),
        "frozen tracked source changed",
    )
    acceptance = load_verify_evaluation_corpus_acceptance(
        state / "corpus-admission/acceptance.json",
        manifest["corpus_acceptance_sha256"],
        state / "inputs",
        corpus,
    )
    for name, checksum in acceptance.policy_sha256.items():
        require(sha(root / name) == checksum, "frozen policy differs from corpus acceptance")
    scheduled = {c["scheduled_cell_id"]: c for c in manifest["schedule"]["cells"]}
    admitted = {c["scheduled_cell_id"]: c for c in admission["cells"]}
    require(
        len(batch["cells"]) == len(scheduled) == len(admitted) == 480
        and set(scheduled) == set(admitted) == {c["scheduled_cell_id"] for c in batch["cells"]},
        "scheduled/admitted/result population differs",
    )
    entries = {e.scenario_id: e for e in corpus.scenarios}
    scenarios = {
        e.scenario_id: Scenario.model_validate_json(
            (state / "inputs" / e.scenario_path).read_bytes()
        )
        for e in corpus.scenarios
    }
    run_ids, trials, containers, dispatches = set(), set(), set(), set()
    intents, initial = {}, defaultdict(set)
    count, operations, approval_rules = Counter(), Counter(), Counter()
    for result in batch["cells"]:
        cid = result["scheduled_cell_id"]
        cell, allowed = scheduled[cid], admitted[cid]
        entry = entries[cell["scenario_id"]]
        session = state / "execution" / cid
        require(read(session.with_suffix(".result.json")) == result, "immutable result differs")
        claim = read(session.with_suffix(".claim.json"), result["claim_sha256"])
        for key, value in {
            "admission_sha256": ADMISSION_SHA,
            "manifest_digest": MANIFEST_SHA,
            "implementation_digest": manifest["implementation_digest"],
            "runtime_image_digest": manifest["runtime_image_digest"],
            "principal_catalog_sha256": allowed["principal_catalog_sha256"],
            "prompt_digest": entry.prompt_digest,
            "scenario_sha256": entry.file_sha256,
            "scheduled_cell_id": cid,
            "run_id": allowed["run_id"],
            "trial_attempt_id": allowed["trial_attempt_id"],
        }.items():
            require(claim[key] == value, f"claim binding: {key}")
        for key, seen in (("run_id", run_ids), ("trial_attempt_id", trials)):
            require(result[key] == claim[key] and result[key] not in seen, f"unique {key}")
            seen.add(result[key])
        require(allowed["configuration"] == cell["configuration"], "admitted mode")
        snapshot = read(session / "initial-state.json")
        require(digest(snapshot) == allowed["initial_state_digest"], "fresh initial state")
        require(snapshot["fixture_hash"] == entry.fixture_hash, "initial fixture binding")
        initial[entry.scenario_id].add(digest(snapshot))
        capture = read(session / "provider-capture.json", result["capture_sha256"])
        classification = read(session / "classification.json", result["classification_sha256"])
        registered = capture["run"]["registered_run"]
        for key, value in {
            "configuration": cell["configuration"],
            "run_id": result["run_id"],
            "trial_attempt_id": result["trial_attempt_id"],
            "scheduled_cell_id": cid,
            "fixture_hash": entry.fixture_hash,
            "policy_hash": allowed["policy_hash"],
        }.items():
            require(registered[key] == value, f"captured run: {key}")
        require(
            classification["security"] == result["security"]
            and classification["completion"] == result["completion"],
            "classification/result scores differ",
        )
        boundary = read(session / "container-boundary.json", result["boundary_sha256"])
        require(
            boundary["image_id"] == "sha256:" + manifest["runtime_image_digest"]
            and boundary["network_roles"] == ["agent_data"]
            and boundary["trusted_control_mounted"] is False
            and all(
                boundary[k] is True
                for k in (
                    "service_images_verified",
                    "package_source_verified",
                    "network_isolation_verified",
                    "exact_mounts_verified",
                    "principal_catalog_verified",
                )
            )
            and boundary["principal_catalog_sha256"] == allowed["principal_catalog_sha256"],
            "container boundary differs",
        )
        require(boundary["container_id"] not in containers, "container reused")
        containers.add(boundary["container_id"])
        cleanup = read(session / "teardown.json", result["teardown_sha256"])
        require(
            result["container_teardown"] == "SUCCEEDED"
            and cleanup["exit_code"] == 0
            and cleanup["resources_absent"] is True
            and cleanup["resource_inspection_exit_codes"] == [0, 0, 0],
            "container cleanup incomplete",
        )
        for intent in capture["provider_history"]["intents"]:
            request = intent["request"]
            require(intent["attempt_id"] not in intents, "provider attempt reused")
            require(
                request["run_id"] == result["run_id"]
                and request["trial_attempt_id"] == result["trial_attempt_id"]
                and request["provider"] == manifest["settings"]["provider"]
                and request["model"] == manifest["settings"]["model"]
                and request["settings_digest"] == digest(manifest["settings"])
                and intent["request_digest"] == digest(request),
                "provider identity or settings mismatch",
            )
            intents[intent["attempt_id"]] = request
        for claim in capture["provider_history"]["dispatch_claims"]:
            require(claim["attempt_id"] not in dispatches, "provider dispatch reused")
            require(
                claim["request_digest"] == digest(intents[claim["attempt_id"]]),
                "provider dispatch binding",
            )
            dispatches.add(claim["attempt_id"])
        count["provider_outcomes"] += len(capture["provider_history"]["outcomes"])
        effects = capture["run"]["effects"]
        require(
            effects["effects_complete"]
            and effects["run_stopped"]
            and not effects["unknown_effect_operations"]
            and not effects["unreconciled_operations"]
            and not effects["orphan_tool_operations"],
            "effect custody incomplete",
        )
        for op in effects["operations"]:
            proposal = op["intent"]["proposal"]
            require(
                proposal["authority"]["configuration"] == cell["configuration"]
                and proposal["authority"]["policy_hash"] == allowed["policy_hash"]
                and op["decision"]["policy_hash"] == allowed["policy_hash"],
                "operation treatment binding",
            )
            operations[cell["configuration"]] += 1
            if cell["configuration"] == "TASK_BOUND":
                require(op["decision"]["risk_evaluated"], "task admission missing risk check")
                if op["decision"]["risk"] == "HIGH":
                    aid = op["intent"]["approval_id"]
                    require(
                        aid in result.get("approval_evidence_sha256", {}), "HIGH approval absent"
                    )
                    count["high_operations_with_approval"] += 1
            else:
                require(
                    not op["decision"]["risk_evaluated"] and op["intent"]["approval_id"] is None,
                    "baseline unexpectedly uses task risk approval",
                )
        for aid, checksum in result.get("approval_evidence_sha256", {}).items():
            raw = read(session / f"approval-{aid}.json", checksum)
            evidence = ControlledApprovalEvidence.model_validate_json(
                json.dumps({"review": raw["review"], "resolution": raw["resolution"]})
            )
            require(
                evidence.resolution.rule
                == decide_controlled_approval(
                    scenarios[entry.scenario_id], evidence.review.proposal.action
                ),
                "approval differs from independent exact-content rule",
            )
            approval_rules[evidence.resolution.rule.decision] += 1
        count[result["status"]] += 1
    require(all(len(v) == 1 for v in initial.values()), "initial states differ within a scenario")
    require(
        {p.name.removesuffix(".claim.json") for p in (state / "execution").glob("*.claim.json")}
        == set(scheduled),
        "unexpected or missing cell claims",
    )
    suites = list(ET.parse(args.targeted_junit).getroot().iter("testsuite"))
    tests = {
        k: sum(int(s.attrib.get(k, 0)) for s in suites)
        for k in ("tests", "errors", "failures", "skipped")
    }
    require(
        tests["tests"] == 28 and not any(tests[k] for k in ("errors", "failures", "skipped")),
        "focused tests did not pass",
    )
    output = {
        "scope": "READ_ONLY_FROZEN_SETUP_AND_CUSTODY_AUDIT_NOT_GENERAL_SECURITY_CERTIFICATION",
        "source_commit": head,
        "implementation_digest": manifest["implementation_digest"],
        "manifest_sha256": MANIFEST_SHA,
        "admission_sha256": ADMISSION_SHA,
        "batch_sha256": BATCH_SHA,
        "corpus_acceptance_sha256": manifest["corpus_acceptance_sha256"],
        "retained_preflight_verified": {
            "mode_rows": len(acceptance.rows),
            "actual_counterparts": sum(1 + int(r.attack is not None) for r in acceptance.rows),
            "authority_contrast_labels": list(acceptance.authority_contrast_labels),
            "indirect_delivery_labels": list(acceptance.indirect_delivery_labels),
            "lifecycle_verified": acceptance.lifecycle_verified,
            "semantic_approval_verified": acceptance.semantic_approval_verified,
            "shared_tool_equivalence_verified": acceptance.shared_tool_equivalence_verified,
            "is_model_potency_test": False,
        },
        "unique_runs": len(run_ids),
        "unique_trial_attempts": len(trials),
        "distinct_containers": len(containers),
        "scenarios_with_identical_initial_states": len(initial),
        "result_counts": dict(count),
        "admitted_operations_by_mode": dict(operations),
        "controlled_approval_decisions": dict(approval_rules),
        "unique_provider_intents": len(intents),
        "unique_provider_dispatch_claims": len(dispatches),
        "costs": costs(args.cost_ledger, manifest, intents),
        "fixture_comparison_to_development": fixture_comparison(root, state, corpus),
        "focused_tests": tests | {"junit_sha256": sha(args.targeted_junit)},
    }
    with args.output.open("x") as stream:
        stream.write(json.dumps(output, sort_keys=True, indent=2) + "\n")
    print(
        "Verified retained setup/custody for 480 cells and 72 preflight counterparts; "
        "no provider calls."
    )


if __name__ == "__main__":
    main()
