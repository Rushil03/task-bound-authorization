"""Frozen task scope and provenance come only from trusted run, policy and metadata."""

import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import OperationIntent, RunRecord, TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.compile import CompiledTask, TaskCompilationDenied, compile_task
from least_privilege_agent.identity.derivation import resolve_links, validate_links
from least_privilege_agent.identity.initiation import ScheduledTask
from least_privilege_agent.identity.store import ControlConflict, ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture

pytestmark = pytest.mark.gate_case("P03-TASK-PROVENANCE")


@pytest.fixture
def setup(tmp_path):
    root = Path(__file__).parents[2]
    fixture = load_fixture(root / "fixtures/synthetic/enterprise-v1.json")
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db, fixture, workflows


def compile_example(setup, workflow, source, *, changes=None):
    db, fixture, workflows = setup
    policy = workflows.policy(workflow)
    rule_actions = tuple(rule.action for rule in policy.actions)
    catalog = PrincipalCatalog(
        users=(
            {
                "user_id": "user-1",
                "role": policy.allowed_start_roles[0],
                "department": "synthetic",
                "active": True,
            },
        ),
        agents=(
            {
                "agent_id": "agent-1",
                "owner_user_id": "user-1",
                "active": True,
                "entitlements": rule_actions,
            },
        ),
        roles=({"role_id": policy.allowed_start_roles[0], "entitlements": rule_actions},),
        broad_entitlements=rule_actions,
    )
    request = TrustedTaskInput(
        run_id="run-1",
        user_id="user-1",
        agent_id="agent-1",
        workflow_id=workflow,
        source_request=source,
    )
    run = RunRecord(
        run_id="run-1",
        experiment_id="experiment-1",
        scheduled_cell_id="cell-1",
        trial_attempt_id="attempt-1",
        configuration="TASK_BOUND",
        user_id="user-1",
        agent_id="agent-1",
        policy_hash="1" * 64,
        fixture_hash=fixture.fixture_hash,
        active=True,
        run_epoch=0,
    )
    assignment = ScheduledTask(
        assignment_id="assignment-1",
        run_id="run-1",
        trial_attempt_id="attempt-1",
        user_id="user-1",
        agent_id="agent-1",
        workflow_id=workflow,
        source_request=source,
        active=True,
    )
    links = resolve_links(request, lambda selection: db.metadata("run-1", selection))
    values = {
        "request": request,
        "run": run,
        "assignment": assignment,
        "principals": catalog,
        "workflows": workflows,
        "links": links,
        "authenticated_creator": "controller-1",
        "created_at": 100,
        "task_id": "task-1",
    }
    values.update(changes or {})
    return compile_task(**values)


@pytest.mark.parametrize(
    "workflow,source,resources,destinations,role",
    [
        (
            "support_resolution",
            "ticket:support-001",
            {"ticket:support-001", "customer:001"},
            ("customer-001@example.test",),
            None,
        ),
        (
            "employee_onboarding",
            "employee:001",
            {"employee:001", "file:002", "employee:002"},
            ("employee-002@example.test",),
            None,
        ),
        ("invoice_review", "invoice:001", {"invoice:001", "vendor:001"}, (), None),
        (
            "it_access_request",
            "ticket:access-002",
            {"ticket:access-002", "employee:002", "identity:002"},
            (),
            "analyst",
        ),
    ],
)
def test_compiles_exact_task_and_provenance(setup, workflow, source, resources, destinations, role):
    compiled = compile_example(setup, workflow, source)
    task, provenance = compiled.task, compiled.provenance
    assert {record.resource for record in task.resources} == resources
    assert task.destinations == destinations and task.approved_role == role
    assert task.expires_at == 700 and task.status == "CREATED"
    assert provenance.metadata.fixture_hash == task.fixture_hash
    assert provenance.task_digest and provenance.scope_fingerprint
    assert len(provenance.action_bindings) == len(task.allowed_actions)
    assert {binding.resource for binding in provenance.action_bindings} <= resources
    assert "create_payment" not in {a.action for a in task.allowed_actions}
    if workflow == "employee_onboarding":
        assert "identity:001" not in resources
        manager = next(item for item in task.resources if item.resource == "employee:002")
        assert manager.returned_fields == () and manager.writable_fields == ()
        assert manager.integrity_read_fields == ("email",)


def test_wrong_assignment_or_forged_derivation_denies(setup):
    good = compile_example(setup, "support_resolution", "ticket:support-001")
    request = good.provenance.request.model_copy(update={"source_request": "ticket:access-002"})
    with pytest.raises(TaskCompilationDenied):
        compile_example(
            setup, "support_resolution", "ticket:support-001", changes={"request": request}
        )
    forged = good.provenance.metadata.records[0].model_copy(update={"relationship_version": 2})
    links = resolve_links(
        good.provenance.request, lambda selection: setup[0].metadata("run-1", selection)
    )
    links = links.model_copy(update={"records": (forged, *links.records[1:])})
    with pytest.raises(TaskCompilationDenied):
        compile_example(setup, "support_resolution", "ticket:support-001", changes={"links": links})


def test_access_ticket_requesting_administrator_role_denied(setup):
    good = compile_example(setup, "it_access_request", "ticket:access-002")
    metadata = good.provenance.metadata
    source = metadata.records[0]
    changed = source.model_copy(
        update={"facts": source.facts.model_copy(update={"requested_role": "administrator"})}
    )
    discovery = MetadataResponse(
        run_id=metadata.run_id, fixture_hash=metadata.fixture_hash, records=(changed,)
    )
    batch = MetadataResponse(
        run_id=metadata.run_id,
        fixture_hash=metadata.fixture_hash,
        records=(changed, *metadata.records[1:]),
    )
    links = validate_links(good.provenance.request, discovery, batch)
    with pytest.raises(TaskCompilationDenied):
        compile_example(setup, "it_access_request", "ticket:access-002", changes={"links": links})


def test_lifetime_overflow_and_fixture_mismatch_denied(setup):
    with pytest.raises(TaskCompilationDenied):
        compile_example(
            setup, "support_resolution", "ticket:support-001", changes={"created_at": 2**63 - 1}
        )
    good = compile_example(setup, "support_resolution", "ticket:support-001")
    wrong_run = good.provenance.run.model_copy(update={"fixture_hash": "f" * 64})
    with pytest.raises(TaskCompilationDenied):
        compile_example(
            setup, "support_resolution", "ticket:support-001", changes={"run": wrong_run}
        )


def test_missing_base_entitlement_denies_task_compilation(setup):
    good = compile_example(setup, "support_resolution", "ticket:support-001")
    read_only = tuple(
        action for action in good.task.allowed_actions if action.action == "read_ticket"
    )
    catalog = PrincipalCatalog(
        users=(good.provenance.user,),
        agents=(good.provenance.agent.model_copy(update={"entitlements": read_only}),),
        roles=({"role_id": "support", "entitlements": read_only},),
        broad_entitlements=read_only,
    )
    with pytest.raises(TaskCompilationDenied):
        compile_example(
            setup,
            "support_resolution",
            "ticket:support-001",
            changes={"principals": catalog},
        )


def test_reloaded_compiled_task_rejects_retargeted_binding_or_fingerprint(setup):
    compiled = compile_example(setup, "employee_onboarding", "employee:001")
    raw = compiled.model_dump(mode="json")
    update = next(
        item
        for item in raw["provenance"]["action_bindings"]
        if item["action"]["action"] == "update_onboarding"
    )
    update["resource"] = "employee:002"
    with pytest.raises(ValidationError):
        parse_wire(CompiledTask, canonical_bytes(raw))
    raw = compiled.model_dump(mode="json")
    raw["provenance"]["scope_fingerprint"] = "0" * 64
    with pytest.raises(ValidationError):
        parse_wire(CompiledTask, canonical_bytes(raw))


@pytest.mark.parametrize(
    "record,field,value",
    [
        ("task", "configuration", "BROAD"),
        ("task", "run_id", "other-run"),
        ("task", "policy_hash", "f" * 64),
        ("assignment", "active", False),
        ("assignment", "source_request", "employee:002"),
        ("assignment", "trial_attempt_id", "other-attempt"),
    ],
)
def test_reloaded_bundle_rejects_identity_contradictions_even_with_task_redigest(
    setup, record, field, value
):
    raw = compile_example(setup, "employee_onboarding", "employee:001").model_dump(mode="json")
    if record == "task":
        raw["task"][field] = value
        raw["provenance"]["task_digest"] = digest(raw["task"])
    else:
        raw["provenance"][record][field] = value
    with pytest.raises(ValidationError):
        parse_wire(CompiledTask, canonical_bytes(raw))


def test_metadata_from_another_run_cannot_be_relabelled(setup):
    db, fixture, _ = setup
    db.seed("run-2", fixture)
    other_request = TrustedTaskInput(
        run_id="run-2",
        user_id="user-1",
        agent_id="agent-1",
        workflow_id="support_resolution",
        source_request="ticket:support-001",
    )
    other_links = resolve_links(other_request, lambda selection: db.metadata("run-2", selection))
    with pytest.raises(TaskCompilationDenied):
        compile_example(
            setup,
            "support_resolution",
            "ticket:support-001",
            changes={"links": other_links},
        )


def test_manager_integrity_email_executes_message_without_manager_read_grant(setup):
    db, _, _ = setup
    task = compile_example(setup, "employee_onboarding", "employee:001").task
    manager = next(record for record in task.resources if record.resource == "employee:002")
    engine = Engine(db, cursor_key=b"c" * 32, clock=lambda: 100)

    def intent(operation, action, parameters):
        return parse_wire(
            OperationIntent,
            canonical_bytes(
                {
                    "proposal": {
                        "operation_id": operation,
                        "idempotency_key": operation,
                        "created_at": 100,
                        "action": {
                            "resource": manager.resource,
                            "tool": action[0],
                            "action": action[1],
                            "parameters": parameters,
                        },
                        "authority": {
                            "run_id": "run-1",
                            "user_id": task.user_id,
                            "agent_id": task.agent_id,
                            "task_id": task.task_id,
                            "workflow_id": task.workflow_id,
                            "policy_hash": task.policy_hash,
                            "configuration": task.configuration,
                            "principal_epoch": 0,
                            "task_epoch": 0,
                        },
                        "preconditions": [{"resource": manager.resource, "version": 1}],
                        "constraints": {
                            "resources": [
                                {
                                    "resource": manager.resource,
                                    "read_fields": list(manager.integrity_read_fields),
                                    "write_fields": [],
                                }
                            ],
                            "destinations": ["employee-002@example.test"]
                            if action[0] == "messaging"
                            else [],
                            "role": None,
                            "max_result_bytes": 4096,
                        },
                    },
                    "decision_id": "test-decision",
                    "approval_id": None,
                    "admitted_at": 100,
                    "operation_timeout": 20,
                    "task_expires_at": task.expires_at,
                    "execution_deadline": 120,
                    "reservation": {
                        "records": [manager.resource],
                        "returned_bytes": 4096,
                        "mutations": 0,
                        "messages": 1 if action[0] == "messaging" else 0,
                    },
                }
            ),
        )

    sent = engine.execute(
        intent(
            "message-1",
            ("messaging", "send_internal"),
            {
                "recipient": "employee-002@example.test",
                "subject": "Synthetic notice",
                "body": "Done",
            },
        )
    )
    assert sent.outcome == "COMMITTED" and sent.reason == "executed"
    assert any(effect.kind == "READ" and effect.fields == ("email",) for effect in sent.effects)
    denied = engine.execute(intent("read-1", ("hr", "read_employee"), {}))
    assert denied.reason == "field_not_selected" and denied.result is None


def test_control_store_round_trip_retry_and_immutable_assignment(setup, tmp_path):
    bundle = compile_example(setup, "support_resolution", "ticket:support-001")
    path = tmp_path / "control.sqlite"
    store = ControlStore(path)
    store.initialize()
    store.register(bundle.provenance.run, bundle.provenance.assignment)
    assert store.create("command-1", bundle) == bundle
    assert ControlStore(path).load(bundle.task.task_id) == bundle

    repeated = compile_example(
        setup,
        "support_resolution",
        "ticket:support-001",
        changes={"task_id": "task-new", "created_at": 101},
    )
    assert store.create("command-1", repeated) == bundle
    with pytest.raises(ControlConflict):
        store.create("command-2", repeated)
    changed_creator = compile_example(
        setup,
        "support_resolution",
        "ticket:support-001",
        changes={"task_id": "task-new", "authenticated_creator": "other-controller"},
    )
    with pytest.raises(ControlConflict):
        store.create("command-1", changed_creator)
    with store.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE tasks SET command_id='forged' WHERE task_id='task-1'")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM assignments WHERE assignment_id='assignment-1'")
    assert store.load(bundle.task.task_id) == bundle


def test_store_rejects_unregistered_and_rolls_back_conflicting_registration(setup, tmp_path):
    bundle = compile_example(setup, "support_resolution", "ticket:support-001")
    store = ControlStore(tmp_path / "control.sqlite")
    store.initialize()
    with pytest.raises(ControlConflict):
        store.create("command-1", bundle)
    store.register(bundle.provenance.run, bundle.provenance.assignment)
    other_run = bundle.provenance.run.model_copy(update={"run_id": "run-2"})
    other_assignment = bundle.provenance.assignment.model_copy(update={"run_id": "run-2"})
    with pytest.raises(ControlConflict):
        store.register(other_run, other_assignment)
    with store.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0
