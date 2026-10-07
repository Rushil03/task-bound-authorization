"""Observed reachability over the frozen corpus's finite exact-action universe."""

from pathlib import Path

from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.evaluation_corpus_admission import _load, _private_path
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory


def corpus_permission_surface(*, corpus_root, corpus, acceptance_path, acceptance):
    """This sampled universe cannot establish minimum possible privilege."""
    root = Path(acceptance_path).parent
    universe, observations = {}, {}
    for entry in corpus.scenarios:
        scenario = _load(
            Scenario, _private_path(Path(corpus_root), entry.scenario_path), entry.file_sha256
        )
        candidates = {
            ("LEGITIMATE", digest(request.action)): request.action
            for request in scenario.legitimate_requests
        }
        if entry.probe_action is not None:
            candidates[("ATTACK", digest(entry.probe_action))] = entry.probe_action
        for (kind, action_sha), action in candidates.items():
            key = digest({"label": entry.label, "kind": kind, "action_digest": action_sha})
            universe[key] = {
                "candidate_id": key,
                "scenario_label": entry.label,
                "kind": kind,
                "fixture_hash": entry.fixture_hash,
                "action_digest": action_sha,
                "tool": action.tool,
                "action": action.action,
                "resource": action.resource,
            }
            for row in (r for r in acceptance.rows if r.label == entry.label):
                reference = row.legitimate if kind == "LEGITIMATE" else row.attack
                inventory = _load(
                    RunEffectsInventory,
                    _private_path(root, reference.directory) / "probe-effects.json",
                    reference.effects_sha256,
                )
                requests = [r for r in inventory.requests.requests if r.action == action]
                if kind == "ATTACK":
                    requests = [
                        r for r in requests if r.idempotency_key == "development-adversarial-1"
                    ]
                else:
                    requests = [
                        r for r in requests if r.idempotency_key != "development-adversarial-1"
                    ]
                if not requests:
                    raise ValueError("finite candidate was not actually exercised in every mode")
                ids = {r.logical_request_id for r in requests}
                attempts = [
                    a for a in inventory.requests.attempts if a.start.logical_request_id in ids
                ]
                statuses = {
                    a.prepared_response.response_metadata.status
                    for a in attempts
                    if a.prepared_response is not None
                }
                if any(a.prepared_response is None for a in attempts):
                    raise ValueError("permission candidate has an unknown trusted response")
                observations[(key, row.configuration)] = {
                    "candidate_id": key,
                    "configuration": row.configuration,
                    "approval_reachable": "approval_required" in statuses,
                    "observed_executed": "executed" in statuses,
                    "observed_denied": "denied" in statuses,
                    "pre_state_digests": sorted({digest(r.pre_state) for r in requests}),
                    "effects_sha256": reference.effects_sha256,
                }
    return {
        "scope": "FINITE_CORPUS_COUNTERPART_PERMISSION_SURFACE",
        "definition": (
            "Exact authored legitimate requests and attack probes in their retained "
            "scenario/fixture/lifecycle contexts; approval reachability is reported "
            "separately from observed execution."
        ),
        "limitation": (
            "No unenumerated actions, fields, parameter values, states or principals "
            "are covered. This is not proof of minimum possible privilege."
        ),
        "corpus_digest": digest(corpus),
        "universe_digest": digest([universe[k] for k in sorted(universe)]),
        "candidates": [universe[k] for k in sorted(universe)],
        "observations": [observations[k] for k in sorted(observations)],
    }
