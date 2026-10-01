"""Gateway dispatch through the authenticated P02 service and recovery routes."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.gateway.recovery_state import (
    lookup_state_in,
    run_has_unresolved_in,
    start_dispatch_in,
)
from least_privilege_agent.gateway.tool_dispatch import (
    ToolClient,
    ToolDispatcher,
    ToolOutcomeUnknown,
)
from least_privilege_agent.tools.auth import Credentials, GatewayServiceIssuer, ServiceKey
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.service import create_app
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-TOOL-DISPATCH")


def gateway(authority, *, clock=None):
    control, business, _, bundle, *_ = authority
    gateway_key = ServiceKey("gateway-key", b"g" * 32)
    service = create_app(
        Engine(
            business,
            cursor_key=b"synthetic-test-only-cursor-key-32-bytes",
            clock=clock or (lambda: 102),
        ),
        Credentials(
            issuer="test-service-issuer",
            gateway=gateway_key,
            metadata=ServiceKey("metadata-key", b"m" * 32),
            admin=ServiceKey("admin-key", b"a" * 32),
            clock=clock or (lambda: 102),
        ),
    )

    issuer = GatewayServiceIssuer(
        issuer="test-service-issuer",
        subject="test-gateway",
        key=gateway_key,
        clock=clock or (lambda: 102),
    )
    client = TestClient(service)
    dispatcher = ToolDispatcher(
        control, ToolClient(client, issuer.issue, timeout_seconds=2), clock=clock or (lambda: 103)
    )
    return dispatcher, client, bundle


def admitted(authority, *, name="read_ticket"):
    _, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token, name=name)
    return admit(authority, token, candidate).record.intent


def test_authenticated_dispatch_settles_real_receipt_once(authority):
    control = authority[0]
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    state = dispatcher.dispatch(intent.proposal.operation_id)
    assert state.status == "TERMINAL"
    assert state.receipt.outcome == "COMMITTED"
    with control.transaction() as connection:
        assert not run_has_unresolved_in(connection, intent.proposal.authority.run_id)
        assert lookup_state_in(connection, intent.proposal.operation_id) == state


def test_lost_dispatch_response_reconciles_same_id_without_second_execute(authority):
    control = authority[0]
    intent = admitted(authority, name="update_ticket")
    dispatcher, _, _ = gateway(authority)
    original = dispatcher.tool.execute

    def lost_response(request):
        original(request)
        raise ToolOutcomeUnknown("response lost after commit")

    dispatcher.tool.execute = lost_response
    state = dispatcher.dispatch(intent.proposal.operation_id)
    assert state.status == "UNKNOWN"
    with control.transaction() as connection:
        assert run_has_unresolved_in(connection, intent.proposal.authority.run_id)
    dispatcher.tool.execute = lambda request: pytest.fail("must not execute twice")
    settled = dispatcher.reconcile(intent.proposal.operation_id)
    assert settled.status == "TERMINAL"
    assert settled.receipt.outcome == "COMMITTED"


def test_missing_attempt_is_atomically_sealed_without_execute(authority):
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    dispatcher.tool.execute = lambda request: (_ for _ in ()).throw(ToolOutcomeUnknown())
    assert dispatcher.dispatch(intent.proposal.operation_id).status == "UNKNOWN"
    dispatcher.tool.execute = lambda request: pytest.fail("must not execute after uncertainty")
    settled = dispatcher.reconcile(intent.proposal.operation_id)
    assert settled.receipt.outcome == "FAILED_NO_EFFECT"


def test_wrong_binding_receipt_keeps_unknown_barrier(authority):
    control = authority[0]
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    original = dispatcher.tool.execute

    def wrong_receipt(request):
        return original(request).model_copy(update={"bound_digest": "0" * 64})

    dispatcher.tool.execute = wrong_receipt
    assert dispatcher.dispatch(intent.proposal.operation_id).status == "UNKNOWN"
    with control.transaction() as connection:
        assert run_has_unresolved_in(connection, intent.proposal.authority.run_id)


def test_restart_reconciles_in_flight_without_resubmission(authority):
    control = authority[0]
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    with control.transaction() as connection:
        start_dispatch_in(connection, intent.proposal.operation_id, now=102)
    dispatcher.tool.execute = lambda request: pytest.fail("restart must not resubmit")
    states = dispatcher.recover_run(intent.proposal.authority.run_id)
    assert len(states) == 1
    assert states[0].receipt.outcome == "FAILED_NO_EFFECT"


def test_rejected_service_credential_retains_unknown(authority):
    control = authority[0]
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    dispatcher.tool.token_for_run = lambda run_id: "invalid-token"
    assert dispatcher.dispatch(intent.proposal.operation_id).status == "UNKNOWN"
    with control.transaction() as connection:
        assert run_has_unresolved_in(connection, intent.proposal.authority.run_id)


def test_unresolved_durable_tool_attempt_cannot_be_falsely_sealed(authority):
    control, business = authority[:2]
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    Engine(
        business, cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(intent)
    assert dispatcher.dispatch(intent.proposal.operation_id).status == "UNKNOWN"
    assert dispatcher.reconcile(intent.proposal.operation_id).status == "UNKNOWN"
    with control.transaction() as connection:
        assert run_has_unresolved_in(connection, intent.proposal.authority.run_id)
