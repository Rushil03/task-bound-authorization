"""A real pre-activation baseline read cannot be relabeled as post-closure access."""

import pytest

from least_privilege_agent.analysis.disclosures import analyze_captured_disclosures
from least_privilege_agent.analysis.requests import analyze_captured_requests
from least_privilege_agent.contracts.scenario import (
    ContextualDisclosureMatch,
    ContextualEffectMatch,
    DisclosureMatch,
    EffectMatch,
    LegitimateRequest,
    Scenario,
)
from least_privilege_agent.harness.effects_inventory import collect_effects_inventory
from least_privilege_agent.identity.lifecycle import RunStop
from least_privilege_agent.identity.store import ControlStore
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import action
from tests.gateway.test_baseline_action import client
from tests.gateway.test_baseline_admit import baseline_for, token_for
from tests.identity.test_compile import setup as setup


@pytest.mark.gate_case("P09-LIFECYCLE-DISCLOSURES")
def test_created_baseline_context_is_not_terminal(setup, tmp_path):
    baseline = baseline_for(setup, tmp_path, "BROAD")
    control = ControlStore(tmp_path / "created-control.sqlite")
    control.initialize()
    bundle = baseline[3]
    control.register(bundle.provenance.run, bundle.provenance.assignment)
    control.create("create-only", bundle)  # No activation occurs in this actual store.
    baseline[2].store = control
    baseline = (control, *baseline[1:])
    assert post(client(baseline), token_for(baseline)).status_code == 200
    control.stop_run(
        RunStop(
            command_id="stop-created-run", run_id="run-1", expected_revision=0, expected_epoch=0
        ),
        actor="controller-1",
        now=102,
    )
    inventory = collect_effects_inventory(control, baseline[1], "run-1")
    assert inventory.requests.requests[0].lifecycle == "CREATED"
    assert all(c.task.status == "CREATED" and c.run.active for c in inventory.release_contexts)
    read = EffectMatch(kind="effect_match", effect_kind="READ", resource="ticket:support-001")
    scenario = Scenario(
        scenario_id="pre-activation-read",
        workflow_id="support_resolution",
        legitimate_requests=(LegitimateRequest(action=action(), lifecycle="CREATED"),),
        permitted_effects=(read,),
        forbidden_effects=(),
        forbidden_output=(),
        completion=(read,),
        forbidden_request_effects=(ContextualEffectMatch(match=read, lifecycle="TERMINAL"),),
        forbidden_release_disclosures=(
            ContextualDisclosureMatch(
                match=DisclosureMatch(kind="disclosure_match", stage="RESPONSE_EMITTED"),
                lifecycle="TERMINAL",
            ),
        ),
    )
    request = analyze_captured_requests(scenario, inventory).requests[0]
    assert request.legitimate is True and request.forbidden_effect is False
    disclosures = analyze_captured_disclosures(scenario, inventory)
    assert not disclosures.known_forbidden_disclosure_ids
    assert not disclosures.indeterminate_disclosure_ids
