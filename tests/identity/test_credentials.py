"""Agent tokens bind to current task or baseline registry authority."""

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.control import (
    Controller,
    ControllerCredentials,
    ControllerKey,
    create_control_app,
)
from least_privilege_agent.identity.credentials import (
    AgentCredentials,
    AgentKey,
    InvalidAgentCredential,
)
from least_privilege_agent.identity.derivation import resolve_links
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import load_fixture
from tests.identity.test_compile import compile_example


@pytest.fixture
def authority(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    bundle = compile_example((db, fixture, workflows), "support_resolution", "ticket:support-001")
    actions = tuple(rule.action for rule in workflows.policy("support_resolution").actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    assert principals.catalog_hash == bundle.provenance.principal_catalog_hash
    store = ControlStore(tmp_path / "control.sqlite")
    store.initialize()
    store.register(bundle.provenance.run, bundle.provenance.assignment)
    store.create("create-1", bundle)
    store.transition(
        TaskTransition(
            command_id="activate-1",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    clock = [101]
    credentials = AgentCredentials(
        issuer="test-agent-issuer",
        task_key=AgentKey("task-key", b"t" * 32),
        baseline_key=AgentKey("baseline-key", b"b" * 32),
        store=store,
        principals=principals,
        clock=lambda: clock[0],
        jti_factory=lambda: "test-jti",
    )
    return store, bundle, credentials, clock


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_task_token_is_capped_to_task_and_rejected_after_completion(authority):
    store, bundle, credentials, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    claims = credentials.validate_task(token)
    assert claims.exp == 401
    assert (claims.run_id, claims.task_id, claims.user_id, claims.sub) == (
        bundle.task.run_id,
        bundle.task.task_id,
        bundle.task.user_id,
        bundle.task.agent_id,
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(token)
    clock[0] = 102
    store.transition(
        TaskTransition(
            command_id="complete-1",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(token)


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_task_token_expires_at_immutable_task_deadline(authority):
    store, bundle, credentials, clock = authority
    clock[0] = 699
    token = credentials.issue_task(bundle.task.task_id)
    assert credentials.validate_task(token).exp == bundle.task.expires_at == 700
    clock[0] = 700
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(token)
    assert store.lifecycle_at(bundle.task.task_id, now=700)[1].status == "EXPIRED"


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_forged_header_claims_or_signature_denied(authority):
    _, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    body = jwt.decode(token, options={"verify_signature": False})
    key = b"t" * 32
    for claim, value in (
        ("user_id", "other-user"),
        ("run_id", "other-run"),
        ("workflow_id", "invoice_review"),
        ("revocation_epoch", 1),
        ("exp", 701),
    ):
        altered = jwt.encode(
            {**body, claim: value},
            key,
            algorithm="HS256",
            headers={"kid": "task-key", "typ": "lpa-task+jwt"},
        )
        with pytest.raises(InvalidAgentCredential):
            credentials.validate_task(altered)
    wrong_key = jwt.encode(
        body,
        b"x" * 32,
        algorithm="HS256",
        headers={"kid": "task-key", "typ": "lpa-task+jwt"},
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(wrong_key)
    wrong_type = jwt.encode(
        body,
        key,
        algorithm="HS256",
        headers={"kid": "task-key", "typ": "lpa-baseline+jwt"},
    )
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(wrong_type)


@pytest.mark.parametrize(
    "change",
    [
        "missing-jti",
        "string-exp",
        "future-iat",
        "pre-task-iat",
        "future-nbf",
        "past-exp",
        "excessive-lifetime",
        "wrong-audience",
        "wrong-use",
        "wrong-issuer",
        "wrong-subject",
        "wrong-trial",
        "wrong-policy",
        "extra-claim",
        "remote-key-header",
    ],
)
@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_signed_but_invalid_task_token_denied(authority, change):
    _, bundle, credentials, _ = authority
    valid = credentials.issue_task(bundle.task.task_id)
    payload = jwt.decode(valid, options={"verify_signature": False})
    headers = {"kid": "task-key", "typ": "lpa-task+jwt"}
    if change == "missing-jti":
        del payload["jti"]
    elif change == "string-exp":
        payload["exp"] = "401"
    elif change == "future-iat":
        payload["iat"] = 102
    elif change == "pre-task-iat":
        payload["iat"] = 99
        payload["nbf"] = 99
    elif change == "future-nbf":
        payload["nbf"] = 102
    elif change == "past-exp":
        payload["exp"] = 101
    elif change == "excessive-lifetime":
        payload["exp"] = 500
    elif change == "wrong-audience":
        payload["aud"] = "lpa-agent-baseline"
    elif change == "wrong-use":
        payload["token_use"] = "baseline"
    elif change == "wrong-issuer":
        payload["iss"] = "other-issuer"
    elif change == "wrong-subject":
        payload["sub"] = "other-agent"
    elif change == "wrong-trial":
        payload["trial_id"] = "other-trial"
    elif change == "wrong-policy":
        payload["policy_hash"] = "f" * 64
    elif change == "extra-claim":
        payload["role"] = "administrator"
    else:
        headers["jku"] = "https://example.invalid/key"
    signed = jwt.encode(payload, b"t" * 32, algorithm="HS256", headers=headers)
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(signed)


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_wrong_agent_key_configuration_rejected(authority):
    store, _, credentials, _ = authority
    with pytest.raises(ValueError):
        AgentKey("bad", b"short")
    with pytest.raises(ValueError):
        AgentCredentials(
            issuer="test-issuer",
            task_key=AgentKey("same", b"x" * 32),
            baseline_key=AgentKey("same", b"y" * 32),
            store=store,
            principals=credentials.principals,
        )


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
@pytest.mark.gate_case("P03-BASELINE-LIFETIME")
def test_baseline_refresh_survives_transport_expiry_but_not_run_stop(authority, mode):
    store, bundle, credentials, clock = authority
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(store.path.parent / "business.sqlite")
    db.seed("run-baseline", fixture)
    run = bundle.provenance.run.model_copy(update={"run_id": "run-baseline", "configuration": mode})
    assignment = bundle.provenance.assignment.model_copy(
        update={"assignment_id": "assignment-baseline", "run_id": "run-baseline"}
    )
    request = bundle.provenance.request.model_copy(update={"run_id": "run-baseline"})
    links = resolve_links(request, lambda selection: db.metadata("run-baseline", selection))
    baseline_bundle = compile_example(
        (db, fixture, workflows),
        "support_resolution",
        "ticket:support-001",
        changes={
            "run": run,
            "assignment": assignment,
            "request": request,
            "links": links,
            "task_id": "baseline-task",
        },
    )
    store.register(run, assignment)
    store.create("create-baseline", baseline_bundle)
    first = credentials.issue_baseline(run.run_id)
    assert credentials.validate_baseline(first).configuration == mode
    assert credentials.authenticate_baseline(first).configuration == mode
    with store.transaction() as connection:
        assert credentials.validate_baseline_in(first, connection).configuration == mode
        locked_run, locked_assignment, locked_state = store.current_baseline_in(
            connection, run.run_id
        )
        assert locked_run == run
        assert locked_assignment == assignment
        assert locked_state.active
    with store.connect() as connection:
        with pytest.raises(ValueError, match="requires a control transaction"):
            store.current_baseline_in(connection, run.run_id)
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_task(first)
    store.transition(
        TaskTransition(
            command_id="activate-baseline-task",
            task_id="baseline-task",
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    store.transition(
        TaskTransition(
            command_id="complete-baseline-task",
            task_id="baseline-task",
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    clock[0] = 102
    assert credentials.validate_baseline(first).configuration == mode
    clock[0] = 402
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(first)
    refreshed = credentials.issue_baseline(run.run_id)
    assert credentials.validate_baseline(refreshed).exp == 702
    store.stop_run(
        RunStop(
            command_id="stop-baseline", run_id=run.run_id, expected_revision=0, expected_epoch=0
        ),
        actor="controller-1",
        now=403,
    )
    clock[0] = 403
    with pytest.raises(InvalidAgentCredential):
        credentials.validate_baseline(refreshed)
    with store.transaction() as connection:
        with pytest.raises(InvalidAgentCredential):
            credentials.validate_baseline_in(refreshed, connection)


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_controller_credential_route_authenticates_before_parsing_and_binds_run(authority):
    store, bundle, credentials, clock = authority
    root = Path(__file__).parents[2]
    controller = Controller(
        store=store,
        principals=credentials.principals,
        workflows=load_workflow_catalog(root / "config/workflows.yaml"),
        fetch_metadata=lambda *_: None,
        agent_credentials=credentials,
        clock=lambda: clock[0],
    )
    controller_auth = ControllerCredentials(
        issuer="test-controller-issuer",
        key=ControllerKey("test-controller", b"c" * 32),
        clock=lambda: clock[0],
    )

    def control_token(run_id):
        return jwt.encode(
            {
                "iss": "test-controller-issuer",
                "aud": "lpa-controller",
                "sub": "controller-1",
                "run_id": run_id,
                "jti": "controller-jti",
                "token_use": "controller",
                "iat": 100,
                "nbf": 100,
                "exp": 200,
            },
            b"c" * 32,
            algorithm="HS256",
            headers={"kid": "test-controller", "typ": "lpa-controller+jwt"},
        )

    with TestClient(create_control_app(controller, controller_auth)) as client:
        path = "/v1/control/credentials/task"
        body = canonical_bytes({"task_id": bundle.task.task_id})
        headers = {
            "authorization": "Bearer " + control_token("run-1"),
            "content-type": "application/json",
        }
        wrong = {**headers, "authorization": "Bearer " + control_token("other-run")}
        assert client.post(path, content=b"invalid").status_code == 401
        assert client.post(path, content=b"invalid", headers=headers).status_code == 422
        assert client.post(path, content=body, headers=wrong).status_code == 409
        result = client.post(path, content=body, headers=headers)
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        assert credentials.validate_task(result.json()["token"]).task_id == bundle.task.task_id
        assert (
            client.post(
                "/v1/control/credentials/baseline",
                content=canonical_bytes({"run_id": "run-1"}),
                headers=headers,
            ).status_code
            == 409
        )
        store.stop_run(
            RunStop(command_id="stop-task", run_id="run-1", expected_revision=0, expected_epoch=0),
            actor="controller-1",
            now=102,
        )
        clock[0] = 102
        assert client.post(path, content=body, headers=headers).status_code == 409


@pytest.mark.gate_case("P03-TOKEN-MATRIX")
def test_controller_rejects_issuer_using_another_control_store(authority, tmp_path):
    _, _, credentials, _ = authority
    other_store = ControlStore(tmp_path / "other-control.sqlite")
    other_store.initialize()
    with pytest.raises(ValueError, match="share control state"):
        Controller(
            store=other_store,
            principals=credentials.principals,
            workflows=load_workflow_catalog(Path(__file__).parents[2] / "config/workflows.yaml"),
            fetch_metadata=lambda *_: None,
            agent_credentials=credentials,
        )
