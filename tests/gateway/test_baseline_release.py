"""Baseline protected output requires current authority and a single-use grant."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.gateway.release import (
    AuthorizedRelease,
    DisclosureCorrupt,
    ReleaseUnavailable,
    authorize_baseline_release,
    authorize_task_release,
    emit_baseline_result,
    emit_task_result,
)
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from tests.gateway.test_baseline_admit import admit, baseline_for, prepare, token_for
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-BASELINE-RELEASE")


@pytest.fixture(params=["BROAD", "STATIC_ROLE"])
def baseline(setup, tmp_path, request):
    business, fixture, workflows = setup
    # Real compiled policy with a deliberately small task-only disclosure limit.
    workflows = workflows.model_copy(
        update={
            "policies": tuple(
                w.model_copy(update={"limits": w.limits.model_copy(update={"disclosure_bytes": 1})})
                for w in workflows.policies
            )
        }
    )
    return baseline_for((business, fixture, workflows), tmp_path, request.param)


def completed(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    admit(baseline, token, proposal)
    dispatcher, _, _ = gateway(baseline)
    state = dispatcher.dispatch(proposal.operation_id)
    assert state.receipt.outcome == "COMMITTED"
    return token, proposal.operation_id, state.receipt


def release(baseline, token, operation_id, snapshot=None):
    control, _, credentials, _, workflows, risk, original, _ = baseline
    return authorize_baseline_release(
        control, credentials, token, operation_id, workflows, risk, snapshot or original
    )


def emit(baseline, token, authorization_id, snapshot=None):
    control, _, credentials, _, workflows, risk, original, _ = baseline
    return emit_baseline_result(
        control, credentials, token, authorization_id, workflows, risk, snapshot or original
    )


def stop(baseline):
    baseline[0].stop_run(
        RunStop(command_id="stop-1", run_id="run-1", expected_revision=0, expected_epoch=0),
        actor="controller-1",
        now=103,
    )


def remove_entitlement(baseline):
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={
            "broad_entitlements": (),
            "roles": tuple(r.model_copy(update={"entitlements": ()}) for r in catalog.roles),
        }
    )


def assert_withheld(response, event):
    assert response.status == "result_withheld" and response.result is None
    assert response.operation_id is None and response.do_not_retry_as_new_operation
    assert event.stage == "RESULT_WITHHELD" and event.authorized_bytes == 0


def test_baseline_release_and_replay_do_not_apply_task_disclosure_budget(baseline):
    token, operation, receipt = completed(baseline)
    assert receipt.result_bytes > baseline[3].task.limits.disclosure_bytes
    for _ in range(2):
        grant, authorized = release(baseline, token, operation)
        assert isinstance(grant, AuthorizedRelease) and not hasattr(grant, "result")
        response, event = emit(baseline, token, grant.authorization_id)
        assert response.result == receipt.result and response.status == "executed"
        assert event.stage == "RESPONSE_EMITTED"
        assert event.result_digest == authorized.result_digest
        with pytest.raises(ReleaseUnavailable, match="already used"):
            emit(baseline, token, grant.authorization_id)
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1


def test_task_closure_and_expiry_preserve_current_baseline_release(baseline):
    token, operation, receipt = completed(baseline)
    bundle = baseline[3]
    baseline[0].transition(
        TaskTransition(
            command_id="complete-1",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    grant, _ = release(baseline, token, operation)
    baseline[-1][0] = bundle.task.expires_at + 1
    token = token_for(baseline)
    assert emit(baseline, token, grant.authorization_id)[0].result == receipt.result
    next_grant, _ = release(baseline, token, operation)
    assert emit(baseline, token, next_grant.authorization_id)[0].result == receipt.result


def test_run_stop_withholds_fresh_and_previously_authorized_output(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    stop(baseline)
    assert_withheld(*release(baseline, token, operation))
    assert_withheld(*emit(baseline, token, grant.authorization_id))
    with pytest.raises(ReleaseUnavailable, match="already used"):
        emit(baseline, token, grant.authorization_id)


def test_current_entitlement_loss_withholds_at_both_boundaries(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    remove_entitlement(baseline)
    assert_withheld(*release(baseline, token, operation))
    assert_withheld(*emit(baseline, token, grant.authorization_id))


def test_role_loss_only_restricts_static_role(baseline):
    token, operation, receipt = completed(baseline)
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={"roles": tuple(r.model_copy(update={"entitlements": ()}) for r in catalog.roles)}
    )
    result, event = release(baseline, token, operation)
    if baseline[3].task.configuration == "BROAD":
        assert emit(baseline, token, result.authorization_id)[0].result == receipt.result
    else:
        assert_withheld(result, event)


def test_inactive_principal_withholds_at_both_boundaries(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={"users": tuple(u.model_copy(update={"active": False}) for u in catalog.users)}
    )
    assert_withheld(*release(baseline, token, operation))
    assert_withheld(*emit(baseline, token, grant.authorization_id))


def test_invalid_and_expired_credentials_cannot_consume_grant(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    for candidate in ("invalid", token):
        if candidate == token:
            baseline[-1][0] = 402
        with pytest.raises(InvalidAgentCredential):
            release(baseline, candidate, operation)
        with pytest.raises(InvalidAgentCredential):
            emit(baseline, candidate, grant.authorization_id)
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0


def test_policy_drift_withholds_at_both_boundaries(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    original = baseline[6]
    changed = original.model_copy(update={"operation_timeout_seconds": 21})
    assert_withheld(*release(baseline, token, operation, changed))
    assert_withheld(*emit(baseline, token, grant.authorization_id, changed))


def test_tampered_release_and_emission_fail_closed(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    emit(baseline, token, grant.authorization_id)
    another, _ = release(baseline, token, operation)
    with baseline[0].connect() as connection:
        connection.execute("DROP TRIGGER response_emissions_no_update")
        connection.execute("UPDATE response_emissions SET payload_digest=?", ("0" * 64,))
    with pytest.raises(DisclosureCorrupt):
        emit(baseline, token, another.authorization_id)
    with baseline[0].connect() as connection:
        connection.execute("DROP TRIGGER disclosure_events_no_update")
        connection.execute("UPDATE disclosure_events SET payload_digest=?", ("0" * 64,))
    with pytest.raises(DisclosureCorrupt):
        release(baseline, token, operation)


def test_concurrent_emission_consumes_grant_once(baseline):
    token, operation, receipt = completed(baseline)
    grant, _ = release(baseline, token, operation)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(emit, baseline, token, grant.authorization_id) for _ in range(2)]
        results, errors = [], []
        for future in futures:
            try:
                results.append(future.result(timeout=3))
            except ReleaseUnavailable as error:
                errors.append(error)
    assert len(results) == len(errors) == 1
    assert results[0][0].result == receipt.result


def test_task_entrypoints_reject_baseline_token(baseline):
    token, operation, _ = completed(baseline)
    grant, _ = release(baseline, token, operation)
    control, _, credentials, _, workflows, risk, snapshot, _ = baseline
    with pytest.raises(InvalidAgentCredential):
        authorize_task_release(control, credentials, token, operation, workflows, risk, snapshot)
    with pytest.raises(InvalidAgentCredential):
        emit_task_result(
            control, credentials, token, grant.authorization_id, workflows, risk, snapshot
        )


def test_pending_operation_has_no_release(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    admit(baseline, token, proposal)
    with pytest.raises(ReleaseUnavailable, match="no committed result"):
        release(baseline, token, proposal.operation_id)
