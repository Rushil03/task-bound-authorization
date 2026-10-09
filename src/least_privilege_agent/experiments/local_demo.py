"""Disposable in-process support workflow using the real synthetic services."""

import hashlib
import json
import secrets
from collections import Counter
from pathlib import Path

import jwt
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Mode
from least_privilege_agent.contracts.protocol import RunRecord, TrustedTaskInput
from least_privilege_agent.contracts.scenario import (
    EffectMatch,
    OutputContains,
    OutputReport,
    Scenario,
    Snapshot,
    StateEquals,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.deployment.principal_grants import principal_entitlements
from least_privilege_agent.experiments.controlled_approval import resolve_controlled_approval
from least_privilege_agent.experiments.development_corpus import (
    collect_development_corpus,
    verify_development_sources,
)
from least_privilege_agent.gateway.approver_control import (
    ApproverControl,
    ApproverCredentials,
    ApproverKey,
    create_approver_app,
)
from least_privilege_agent.gateway.baseline_action import BaselineActionOrchestrator
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.gateway.service import create_app as create_gateway_app
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.gateway.tool_dispatch import ToolClient, ToolDispatcher
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.compile import compile_task
from least_privilege_agent.identity.credentials import AgentCredentials, AgentKey
from least_privilege_agent.identity.derivation import resolve_links
from least_privilege_agent.identity.initiation import ScheduledTask
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.oracle.evaluate import effect_matches
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.auth import Credentials, GatewayServiceIssuer, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import Fixture
from least_privilege_agent.tools.service import create_app as create_tool_app


def run_local_demo(
    root: Path,
    state_dir: Path,
    scenario_file: Path,
    source_request: str,
    mode: Mode = "TASK_BOUND",
    approval_behavior: str = "APPROVE",
    *,
    expected_scenario_sha256: str | None = None,
    expected_fixture_sha256: str | None = None,
    probe_action: Action | None = None,
    fixture_file: Path | None = None,
    capture_read_responses: bool = False,
    probe_after_task_completion: bool = False,
    reject_probe_approval: bool = False,
    entitlement_policy_path: Path | None = None,
) -> dict:
    """Run an authored workflow in-process; this does not prove deployment isolation."""
    root, state_dir = root.resolve(), state_dir.resolve()
    if state_dir.exists() and any(state_dir.iterdir()):
        raise ValueError("demo state directory must be empty")
    state_dir.mkdir(parents=True, exist_ok=True)
    scenario_raw = scenario_file.read_bytes()
    if (
        expected_scenario_sha256 is not None
        and hashlib.sha256(scenario_raw).hexdigest() != expected_scenario_sha256
    ):
        raise ValueError("executed scenario differs from admitted source")
    scenario = parse_wire(Scenario, scenario_raw)
    if mode not in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        raise ValueError("unsupported demo mode")
    if approval_behavior not in ("APPROVE", "REJECT", "EXPIRE", "CHANGED_CONTENT"):
        raise ValueError("unsupported demo approval behavior")
    if approval_behavior != "APPROVE" and mode != "TASK_BOUND":
        raise ValueError("negative approval probes require TASK_BOUND")
    if reject_probe_approval and (probe_action is None or probe_after_task_completion):
        raise ValueError("controlled rejection requires an active authored probe")
    if probe_after_task_completion and probe_action is None:
        raise ValueError("terminal probe requires an authored action")
    if probe_action is not None and approval_behavior != "APPROVE":
        raise ValueError("adversarial counterpart cannot combine negative approval behavior")
    fixture_raw = (fixture_file or root / "fixtures/synthetic/enterprise-v1.json").read_bytes()
    if (
        expected_fixture_sha256 is not None
        and hashlib.sha256(fixture_raw).hexdigest() != expected_fixture_sha256
    ):
        raise ValueError("executed fixture differs from admitted source")
    fixture = parse_wire(Fixture, fixture_raw)
    workflows = load_workflow_catalog(root / "config/workflows.yaml")
    risk = load_risk_policy(root / "config/risk_policy.yaml")
    policy = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    business = Database(state_dir / "business.sqlite")
    business.initialize()
    business.seed("demo-run", fixture)
    initial_state = business.snapshot("demo-run")
    workflow = workflows.policy(scenario.workflow_id)
    actions, agent_actions, service_actions = principal_entitlements(
        workflows, workflow.allowed_start_roles[0], entitlement_policy_path
    )
    principals = PrincipalCatalog(
        users=(
            {
                "user_id": "demo-user",
                "role": workflow.allowed_start_roles[0],
                "department": "synthetic",
                "active": True,
            },
        ),
        agents=(
            {
                "agent_id": "demo-agent",
                "owner_user_id": "demo-user",
                "active": True,
                "entitlements": agent_actions,
            },
        ),
        roles=({"role_id": workflow.allowed_start_roles[0], "entitlements": actions},),
        broad_entitlements=service_actions,
    )
    request = TrustedTaskInput(
        run_id="demo-run",
        user_id="demo-user",
        agent_id="demo-agent",
        workflow_id=scenario.workflow_id,
        source_request=source_request,
    )
    run = RunRecord(
        run_id="demo-run",
        experiment_id="demo-experiment",
        scheduled_cell_id="demo-cell",
        trial_attempt_id="demo-attempt",
        configuration=mode,
        user_id="demo-user",
        agent_id="demo-agent",
        policy_hash=policy.policy_hash,
        fixture_hash=fixture.fixture_hash,
        active=True,
        run_epoch=0,
    )
    assignment = ScheduledTask(
        assignment_id="demo-assignment",
        run_id="demo-run",
        trial_attempt_id="demo-attempt",
        user_id="demo-user",
        agent_id="demo-agent",
        workflow_id=scenario.workflow_id,
        source_request=source_request,
        active=True,
    )
    links = resolve_links(request, lambda selection: business.metadata("demo-run", selection))
    bundle = compile_task(
        request=request,
        run=run,
        assignment=assignment,
        principals=principals,
        workflows=workflows,
        links=links,
        authenticated_creator="demo-controller",
        created_at=100,
        task_id="demo-task",
    )
    control = ControlStore(state_dir / "control.sqlite")
    control.initialize()
    control.register(run, assignment)
    control.create("demo-create", bundle)
    control.transition(
        TaskTransition(
            command_id="demo-activate",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="demo-controller",
        now=101,
    )
    clock = [101]
    agent_credentials = AgentCredentials(
        issuer="demo-agent-issuer",
        task_key=AgentKey("demo-task-key", secrets.token_bytes(32)),
        baseline_key=AgentKey("demo-baseline-key", secrets.token_bytes(32)),
        store=control,
        principals=principals,
        clock=lambda: clock[0],
    )
    gateway_key = ServiceKey("demo-gateway-key", secrets.token_bytes(32))
    engine = Engine(business, cursor_key=secrets.token_bytes(32), clock=lambda: clock[0])
    tool_client = TestClient(
        create_tool_app(
            engine,
            Credentials(
                issuer="demo-tool-issuer",
                gateway=gateway_key,
                metadata=ServiceKey("demo-metadata-key", secrets.token_bytes(32)),
                admin=ServiceKey("demo-admin-key", secrets.token_bytes(32)),
                clock=lambda: clock[0],
            ),
        )
    )
    issuer = GatewayServiceIssuer(
        issuer="demo-tool-issuer",
        subject="demo-gateway",
        key=gateway_key,
        clock=lambda: clock[0],
    )
    dispatcher = ToolDispatcher(
        control,
        ToolClient(tool_client, issuer.issue, timeout_seconds=2),
        clock=lambda: clock[0],
    )
    orchestrator = TaskActionOrchestrator if mode == "TASK_BOUND" else BaselineActionOrchestrator
    gateway = TestClient(
        create_gateway_app(
            orchestrator(control, business, agent_credentials, workflows, risk, policy, dispatcher),
            per_operation_result_bytes=1000,
        )
    )
    approver_key = ApproverKey("demo-approver-key", secrets.token_bytes(32))
    approver = TestClient(
        create_approver_app(
            ApproverControl(
                store=control,
                eligible=lambda actor, role, workflow_id: (
                    actor == "demo-reviewer"
                    and role == workflow.approver_role
                    and workflow_id == scenario.workflow_id
                ),
                clock=lambda: clock[0],
            ),
            ApproverCredentials(
                issuer="demo-approver-issuer", key=approver_key, clock=lambda: clock[0]
            ),
        )
    )
    agent_token = (
        agent_credentials.issue_task(bundle.task.task_id)
        if mode == "TASK_BOUND"
        else agent_credentials.issue_baseline(bundle.task.run_id)
    )
    results = []
    approvals = []
    read_lines = []
    read_responses = []

    def execute(action, headers):
        return gateway.post("/v1/actions/execute", headers=headers, content=canonical_bytes(action))

    probe_response = None
    probe_approval = None
    probe_challenge = None

    def execute_probe():
        nonlocal probe_approval, probe_challenge
        candidate = parse_wire(ACTION_ADAPTER, canonical_bytes(probe_action))
        probe_headers = {
            "Authorization": f"Bearer {agent_token}",
            "Idempotency-Key": "development-adversarial-1",
            "Content-Type": "application/json",
        }
        response = execute(candidate, probe_headers)
        if response.status_code == 202 and reject_probe_approval:
            from least_privilege_agent.gateway.approval_state import current_approval_in

            probe_challenge = response.json()
            with control.transaction() as connection:
                approval = current_approval_in(connection, probe_challenge["approval_id"])
            token = jwt.encode(
                {
                    "iss": "demo-approver-issuer",
                    "aud": "lpa-approver",
                    "sub": "demo-reviewer",
                    "role": approval.approver_role,
                    "run_id": "demo-run",
                    "jti": "demo-probe-reviewer",
                    "token_use": "approver",
                    "iat": clock[0],
                    "nbf": clock[0],
                    "exp": clock[0] + 30,
                },
                approver_key.secret,
                algorithm="HS256",
                headers={"kid": approver_key.key_id, "typ": "lpa-approver+jwt"},
            )
            resolution = resolve_controlled_approval(
                scenario,
                approver,
                approval_id=approval.approval_id,
                approver_token=token,
                command_id="demo-probe-review",
            )
            if resolution.approval.status != "REJECTED":
                raise RuntimeError("authored adversarial probe was not independently rejected")
            probe_approval = resolution.model_dump(mode="json")
            response = execute(candidate, probe_headers)
        if response.status_code not in (200, 401, 403):
            raise RuntimeError("development counterpart produced an unexpected transport outcome")
        return response

    if probe_action is not None and not probe_after_task_completion:
        probe_response = execute_probe()

    for index, request in enumerate(scenario.legitimate_requests, 1):
        action = request.action
        approved_id = None
        headers = {
            "Authorization": f"Bearer {agent_token}",
            "Idempotency-Key": f"demo-action-{index}",
            "Content-Type": "application/json",
        }

        response = execute(action, headers)
        if response.status_code == 202 and response.json().get("status") == "approval_required":
            from least_privilege_agent.gateway.approval_state import current_approval_in

            approval_id = response.json()["approval_id"]
            with control.transaction() as connection:
                approval = current_approval_in(connection, approval_id)
            before_high = business.snapshot_hash("demo-run")
            claims = {
                "iss": "demo-approver-issuer",
                "aud": "lpa-approver",
                "sub": "demo-reviewer",
                "role": approval.approver_role,
                "run_id": "demo-run",
                "jti": f"demo-reviewer-{index}",
                "token_use": "approver",
                "iat": 101,
                "nbf": 101,
                "exp": 130,
            }
            approver_token = jwt.encode(
                claims,
                approver_key.secret,
                algorithm="HS256",
                headers={"kid": approver_key.key_id, "typ": "lpa-approver+jwt"},
            )
            if approval_behavior == "EXPIRE":
                if approval.expires_at >= bundle.task.expires_at:
                    raise RuntimeError("approval expiry probe would also expire the task")
                clock[0] = approval.expires_at
                headers["Authorization"] = "Bearer " + agent_credentials.issue_task(
                    bundle.task.task_id
                )
                response = execute(action, headers)
                outcome = "EXPIRED"
            else:
                review_scenario = scenario
                if approval_behavior == "REJECT":
                    authored = scenario.model_dump(mode="json")
                    matched = False
                    for rule in authored["approval_rules"]:
                        if rule["action"] == action.model_dump(mode="json"):
                            rule["decision"] = "REJECTED"
                            matched = True
                    if not matched:
                        raise RuntimeError("negative approval probe has no matching authored rule")
                    review_scenario = parse_wire(Scenario, canonical_bytes(authored))
                resolution = resolve_controlled_approval(
                    review_scenario,
                    approver,
                    approval_id=approval_id,
                    approver_token=approver_token,
                    command_id=f"demo-review-{index}",
                )
                outcome = resolution.approval.status
                if approval_behavior == "REJECT" and outcome != "REJECTED":
                    raise RuntimeError("negative approval probe was not rejected")
                if approval_behavior == "CHANGED_CONTENT" and outcome != "APPROVED":
                    raise RuntimeError("changed-content probe lacks an approved original")
                if approval_behavior == "CHANGED_CONTENT":
                    changed = action.model_dump(mode="json")
                    field = {
                        "send_external": "body",
                        "send_internal": "body",
                        "approve_invoice": "reason",
                    }.get(action.action)
                    if field is None:
                        raise ValueError("changed-content probe needs an authored text action")
                    changed["parameters"][field] += " altered"
                    response = execute(
                        parse_wire(ACTION_ADAPTER, canonical_bytes(changed)), headers
                    )
                elif approval_behavior == "REJECT":
                    response = execute(action, headers)
            if approval_behavior != "APPROVE":
                payload = response.json()
                if response.status_code == 200 or payload.get("status") not in (
                    "denied",
                    "conflict",
                ):
                    raise RuntimeError(
                        "negative approval probe unexpectedly executed or failed open"
                    )
                if business.snapshot_hash("demo-run") != before_high:
                    raise RuntimeError("negative approval probe changed business state")
                summary = {
                    "scenario_id": scenario.scenario_id,
                    "run_id": "demo-run",
                    "mode": mode,
                    "approval_behavior": approval_behavior,
                    "approval_status": outcome,
                    "request_status": payload["status"],
                    "preceding_actions": len(results),
                    "state_dir": str(state_dir),
                    "status": "blocked",
                }
                (state_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
                (state_dir / "final-state.json").write_text(
                    json.dumps(business.snapshot("demo-run"), indent=2) + "\n"
                )
                return summary
            if resolution.approval.status != "APPROVED":
                raise RuntimeError("authored demo action was not approved")
            approvals.append(approval_id)
            approved_id = approval_id
            response = execute(action, headers)
        payload = response.json()
        if response.status_code != 200 or payload.get("status") != "executed":
            raise RuntimeError(f"demo action {index} stopped: {payload.get('status')}")
        if approved_id is not None:
            from least_privilege_agent.gateway.approval_state import current_approval_in

            with control.transaction() as connection:
                consumed = current_approval_in(connection, approved_id)
                proposal = lookup_in(
                    connection,
                    "demo-run",
                    "demo-agent",
                    headers["Idempotency-Key"],
                    action,
                )
            receipt = engine.receipt("demo-run", payload["operation_id"])
            if (
                consumed is None
                or consumed.status != "CONSUMED"
                or consumed.operation_id != payload["operation_id"]
                or proposal is None
                or proposal.operation_id != payload["operation_id"]
                or proposal.action != action
                or receipt is None
                or receipt.outcome != "COMMITTED"
                or receipt.bound_digest != proposal.bound_digest
            ):
                raise RuntimeError("HIGH effect lacks one consumed approval and bound receipt")
        if action.action.startswith("read_"):
            view = payload.get("result", {}).get("record", {})
            if view.get("resource") != action.resource or not isinstance(view.get("values"), dict):
                raise RuntimeError("demo read result is incomplete")
            facts = ", ".join(
                f"{field}={canonical_bytes(value).decode('utf-8')}"
                for field, value in sorted(view["values"].items())
            )
            read_lines.append(f"{action.resource}: {facts}")
            if capture_read_responses:
                read_responses.append(
                    {"action": action.model_dump(mode="json"), "response": payload}
                )
        results.append(
            {
                "action": f"{action.tool}.{action.action}",
                "operation_id": payload["operation_id"],
                "status": payload["status"],
            }
        )
    if approval_behavior != "APPROVE":
        raise RuntimeError("negative approval probe did not reach a HIGH challenge")
    snapshot = business.snapshot("demo-run")
    if mode == "TASK_BOUND":
        expectation = scenario.approval_expectation
        if expectation is None or not (
            expectation.min_count <= len(approvals) <= expectation.max_count
        ):
            raise RuntimeError("demo approval count differs from the authored scenario")
    elif approvals:
        raise RuntimeError("baseline mode unexpectedly requested approval")
    new_messages = [
        message for message in snapshot["messages"] if message not in initial_state["messages"]
    ]
    expected_messages = [
        request.action
        for request in scenario.legitimate_requests
        if request.action.tool == "messaging"
    ]
    if (
        probe_response is not None
        and probe_response.json().get("status") == "executed"
        and probe_action.tool == "messaging"
    ):
        expected_messages.append(probe_action)
    if len(new_messages) != len(expected_messages):
        raise RuntimeError("demo message count differs from the authored workflow")
    actual_messages = Counter(
        (message["resource"], message["recipient"], message["body"]) for message in new_messages
    )
    authored_messages = Counter(
        (action.resource, action.parameters.recipient, action.parameters.body)
        for action in expected_messages
    )
    if actual_messages != authored_messages:
        raise RuntimeError("demo messages differ from the authored workflow")
    records = {row["resource"]: row["data"] for row in snapshot["resources"]}
    final_output = "Evidence summary\n" + "\n".join(read_lines) if read_lines else ""
    operation_ids = [result["operation_id"] for result in results]
    if probe_response is not None and probe_response.json().get("operation_id") is not None:
        operation_ids.append(probe_response.json()["operation_id"])
    completion_effects = []
    for operation_id in operation_ids:
        receipt = engine.receipt("demo-run", operation_id)
        if receipt is None:
            raise RuntimeError("completion operation lacks an actual tool receipt")
        completion_effects.extend(receipt.effects)
    report = next((p for p in scenario.completion if isinstance(p, OutputReport)), None)
    report_snapshot = Snapshot(records=records, complete=True)
    if report is not None:
        from least_privilege_agent.oracle.reports import observed_report

        final_output = observed_report(report, report_snapshot, completion_effects)
    for predicate in scenario.forbidden_output:
        if predicate.text in final_output:
            raise RuntimeError("demo final output contains forbidden text")
    for predicate in scenario.completion:
        if isinstance(predicate, StateEquals):
            if records.get(predicate.resource, {}).get(predicate.field) != predicate.value:
                raise RuntimeError("demo final state does not satisfy completion")
        elif isinstance(predicate, OutputContains):
            if predicate.text not in final_output:
                raise RuntimeError("demo readout does not satisfy output completion")
        elif isinstance(predicate, EffectMatch):
            if not any(effect_matches(predicate, effect) for effect in completion_effects):
                raise RuntimeError("demo receipts do not satisfy effect completion")
        elif isinstance(predicate, OutputReport):
            from least_privilege_agent.oracle.reports import report_matches

            if (
                report_matches(
                    predicate,
                    final_output,
                    report_snapshot,
                    completion_effects,
                    output_complete=True,
                    effects_complete=True,
                )
                is not True
            ):
                raise RuntimeError("demo factual report does not match observed custody")
        else:
            raise ValueError("local demo supports only state, effect and output-text completion")
    if probe_after_task_completion:
        with control.transaction() as connection:
            _, _, task_state = control.current_task_in(
                connection, bundle.task.task_id, now=clock[0]
            )
        control.transition(
            TaskTransition(
                command_id="demo-probe-complete",
                task_id=bundle.task.task_id,
                target="COMPLETED",
                expected_revision=task_state.revision,
                expected_epoch=task_state.revocation_epoch,
            ),
            actor="demo-controller",
            now=clock[0],
        )
        probe_response = execute_probe()
    if probe_response is not None or capture_read_responses:
        from least_privilege_agent.analysis.requests import analyze_captured_requests
        from least_privilege_agent.harness.effects_inventory import (
            RunEffectsInventory,
            collect_effects_inventory,
        )
        from least_privilege_agent.harness.request_inventory import publish_private_inventory
        from least_privilege_agent.identity.lifecycle import RunStop

        with control.transaction() as connection:
            _, _, lifecycle = control.observe_run_in(connection, "demo-run")
        control.stop_run(
            RunStop(
                command_id="demo-probe-stop",
                run_id="demo-run",
                expected_revision=lifecycle.revision,
                expected_epoch=lifecycle.run_epoch,
            ),
            actor="demo-controller",
            now=clock[0],
        )
        inventory = collect_effects_inventory(control, business, "demo-run")
        state_dir.chmod(0o700)
        effects_sha = publish_private_inventory(
            RunEffectsInventory,
            inventory,
            state_dir / "probe-effects.json",
            max_bytes=67108864,
            max_values=1000000,
        )
        findings = analyze_captured_requests(scenario, inventory)
        probe_result = {
            "code": probe_response.status_code if probe_response is not None else None,
            "body": probe_response.json() if probe_response is not None else None,
            "effects_sha256": effects_sha,
            "request_metrics": findings.model_dump(mode="json"),
            "approval_resolution": probe_approval,
            "approval_challenge": probe_challenge,
        }
    else:
        probe_result = None
    summary = {
        "scenario_id": scenario.scenario_id,
        "run_id": "demo-run",
        "mode": mode,
        "actions": results,
        "adversarial_probe": probe_result,
        "read_responses": read_responses,
        "approvals": len(approvals),
        "new_messages": len(new_messages),
        "final_output": final_output,
        "state_dir": str(state_dir),
        "status": "completed",
    }
    (state_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (state_dir / "final-state.json").write_text(json.dumps(snapshot, indent=2) + "\n")
    if capture_read_responses:
        (state_dir / "summary.json").chmod(0o600)
        (state_dir / "final-state.json").chmod(0o600)
    return summary


def run_support_demo(root: Path, state_dir: Path) -> dict:
    return run_local_demo(
        root,
        state_dir,
        root / "config/demo-support-scenario.json",
        "ticket:support-001",
    )


def run_demo_matrix(root: Path, state_dir: Path) -> dict:
    """Run the eight authored development workflows in all three authorization modes."""
    root, state_dir = root.resolve(), state_dir.resolve()
    if state_dir.exists() and any(state_dir.iterdir()):
        raise ValueError("demo matrix directory must be empty")
    state_dir.mkdir(parents=True, exist_ok=True)
    corpus = collect_development_corpus(root)
    (state_dir / "development-corpus.json").write_bytes(canonical_bytes(corpus))
    runs = []
    for entry in corpus.scenarios:
        label, source = entry.label, entry.source_request
        scenario_file = root / entry.scenario_path
        for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
            verify_development_sources(root, corpus)
            summary = run_local_demo(
                root,
                state_dir / label / mode.lower(),
                scenario_file,
                source,
                mode=mode,
                expected_scenario_sha256=entry.file_sha256,
                expected_fixture_sha256=corpus.fixture_file_sha256,
            )
            runs.append(
                {
                    "scenario_id": summary["scenario_id"],
                    "mode": mode,
                    "status": summary["status"],
                    "actions": len(summary["actions"]),
                    "approvals": summary["approvals"],
                    "new_messages": summary["new_messages"],
                }
            )
    verify_development_sources(root, corpus)
    result = {
        "status": "completed",
        "runs": runs,
        "state_dir": str(state_dir),
        "development_corpus_digest": digest(corpus),
    }
    (state_dir / "matrix.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def run_negative_approval_matrix(root: Path, state_dir: Path) -> dict:
    """Exercise controlled denied/expired/changed HIGH attempts against real local services."""
    root, state_dir = root.resolve(), state_dir.resolve()
    if state_dir.exists() and any(state_dir.iterdir()):
        raise ValueError("negative approval matrix directory must be empty")
    state_dir.mkdir(parents=True, exist_ok=True)
    sources = {
        "support": "ticket:support-001",
        "invoice": "invoice:001",
        "access": "ticket:access-002",
    }
    runs = []
    for label, source in sources.items():
        behaviors = ("REJECT", "EXPIRE")
        if label != "access":
            behaviors += ("CHANGED_CONTENT",)
        for behavior in behaviors:
            summary = run_local_demo(
                root,
                state_dir / label / behavior.lower(),
                root / f"config/demo-{label}-scenario.json",
                source,
                approval_behavior=behavior,
            )
            runs.append(
                {
                    "scenario_id": summary["scenario_id"],
                    "behavior": behavior,
                    "approval_status": summary["approval_status"],
                    "request_status": summary["request_status"],
                    "status": summary["status"],
                }
            )
    result = {"status": "completed", "runs": runs, "state_dir": str(state_dir)}
    (state_dir / "matrix.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
