"""Real GPT support demo over disposable loopback or container services; not study evidence."""

import hashlib
import json
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import jwt

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.deployment.local import provision_local
from least_privilege_agent.experiments.corpus_runtime import (
    entry_base_label,
    entry_fixture,
    entry_prompt_digest,
    lifecycle_variant_type,
    verify_corpus_sources,
)
from least_privilege_agent.experiments.development_corpus import DEVELOPMENT_SOURCES
from least_privilege_agent.experiments.development_prompts import (
    PROMPTS,
    verify_development_goal,
)
from least_privilege_agent.harness.conversation_input import prepare_conversation_input
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.principal_freeze import verify_principal_bindings
from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger
from least_privilege_agent.harness.runtime import load_harness
from least_privilege_agent.harness.submissions import HostLedger
from least_privilege_agent.harness.turn_ledger import ProviderTurnLedger
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.tools.database import Database


def run_openai_support_demo(
    root: Path,
    cost_directory: Path,
    api_credential_path: Path,
    *,
    container=False,
    frozen_implementation_digest=None,
    frozen_runtime_image_digest=None,
    frozen_principal_catalog_sha256=None,
    label="support",
    scenario_file=None,
    initial_prompt=None,
    frozen_corpus=None,
    admitted_run=None,
    prepared_state=None,
    settings=None,
    budget=None,
    spending_limits=None,
    max_turns=8,
    wall_seconds=600,
    evidence_session=None,
):
    """Retain private evidence, verify actual goals and stop listeners on every exit."""
    root = root.resolve()
    from least_privilege_agent.harness.implementation_freeze import (
        implementation_digest,
        verify_implementation,
    )

    frozen_implementation_digest = frozen_implementation_digest or implementation_digest()
    verify_implementation(frozen_implementation_digest)
    from least_privilege_agent.contracts.scenario import Scenario
    from least_privilege_agent.contracts.serialization import parse_wire

    if label not in PROMPTS:
        raise ValueError("unknown development prompt label")
    if (
        scenario_file is not None or initial_prompt is not None or frozen_corpus is not None
    ) and admitted_run is None:
        raise ValueError("selected scenario and prompt overrides require an admitted run")
    if (scenario_file is not None or initial_prompt is not None) and frozen_corpus is None:
        raise ValueError("selected scenario and prompt require their frozen corpus")
    prompt = PROMPTS[label] if initial_prompt is None else initial_prompt
    scenario_path = scenario_file or root / f"config/demo-{label}-scenario.json"
    scenario = parse_wire(Scenario, scenario_path.read_bytes())
    if frozen_corpus is not None:
        verify_corpus_sources(root, frozen_corpus)
        entries = [
            entry
            for entry in frozen_corpus.scenarios
            if root / entry.scenario_path == scenario_path
        ]
        if len(entries) != 1:
            raise ValueError("selected scenario is absent from frozen corpus")
        selected = entries[0]
        expected_label = entry_base_label(selected)
        expected_prompt = entry_prompt_digest(selected)
        if (
            label != expected_label
            or digest({"prompt": prompt}) != expected_prompt
            or admitted_run.fixture_hash != entry_fixture(frozen_corpus, selected)[2]
            or scenario.scenario_id != selected.scenario_id
            or digest(scenario) != selected.scenario_digest
        ):
            raise ValueError("selected provider inputs differ from frozen admission")
    workflow_id = scenario.workflow_id
    source_request = (
        selected.source_request if frozen_corpus is not None else DEVELOPMENT_SOURCES[label]
    )
    approver_role = (
        load_workflow_catalog(root / "config/workflows.yaml").policy(workflow_id).approver_role
    )
    docker = shutil.which("docker") if container else None
    if container and docker is None:
        raise RuntimeError("Docker is required for container mode; no provider request was sent")
    api_credential_path = api_credential_path.absolute()
    private = cost_directory.absolute()
    if not (private / "provider-costs.sqlite").exists():
        raise ValueError("support demo requires the existing operator-owned shared cost ledger")
    session = (
        evidence_session.absolute()
        if evidence_session is not None
        else private / ("controller-" + secrets.token_hex(8))
    )
    session.mkdir(mode=0o700)
    for _ in range(100):
        base = 20000 + secrets.randbelow(30000)
        sockets = []
        try:
            for port in range(base, base + 4):
                s = socket.socket()
                sockets.append(s)
                s.bind(("127.0.0.1", port))
            break
        except OSError:
            continue
        finally:
            for s in sockets:
                s.close()
    else:
        raise RuntimeError("No free loopback port block")
    if (admitted_run is None) != (prepared_state is None):
        raise ValueError("admitted run and prepared state must be supplied together")
    run_id = admitted_run.run_id if admitted_run else "live-" + secrets.token_hex(8)
    trial_id = admitted_run.trial_attempt_id if admitted_run else "trial-" + secrets.token_hex(8)
    configuration = admitted_run.configuration if admitted_run else "TASK_BOUND"
    state = prepared_state.absolute() if prepared_state else session / "stack"
    if admitted_run is not None:
        from least_privilege_agent.contracts.serialization import canonical_bytes, decode_json

        manifest = decode_json((state / "stack.json").read_bytes())
        prepared_control = state / ("control/control.sqlite" if container else "control.sqlite")
        with ControlStore(prepared_control).transaction() as connection:
            recorded, _, lifecycle = ControlStore(prepared_control).observe_run_in(
                connection, run_id
            )
            prior_tasks = connection.execute(
                "SELECT count(*) FROM tasks WHERE run_id=?", (run_id,)
            ).fetchone()[0]
            prior_requests = connection.execute(
                "SELECT count(*) FROM logical_requests WHERE run_id=?", (run_id,)
            ).fetchone()[0]
        if prior_tasks or prior_requests:
            raise ValueError("admitted run has already started; no retry is permitted")
        if recorded != admitted_run or not lifecycle.active or lifecycle.run_epoch:
            raise ValueError("prepared state differs from the exact unused admitted run")
        if (
            manifest["run_id"],
            manifest["configuration"],
            manifest["workflow_id"],
            manifest["source_request"],
        ) != (run_id, configuration, workflow_id, source_request):
            raise ValueError("workflow execution differs from admitted assignment")
    if container:
        from least_privilege_agent.deployment.container import provision_container
        from least_privilege_agent.deployment.control_transport import ContainerControlClient

        if admitted_run is None:
            manifest = provision_container(
                root,
                state,
                run_id=run_id,
                trial_attempt_id=trial_id,
                agent_provider_egress=False,
                workflow_id=workflow_id,
                source_request=source_request,
            )
        if admitted_run is None:
            from least_privilege_agent.deployment.container_image import (
                pin_container_image,
                runtime_image_digest,
            )

            frozen_runtime_image_digest = runtime_image_digest()
            manifest = pin_container_image(manifest, frozen_runtime_image_digest)
        if (
            frozen_runtime_image_digest is None
            or manifest.get("runtime_image_digest") != frozen_runtime_image_digest
        ):
            raise ValueError("paid container execution requires a frozen runtime image")
        if manifest["agent_network_roles"] != ["agent_data"]:
            raise ValueError("paid container execution requires gateway-only agent networking")
        from least_privilege_agent.deployment.docker_cli import docker_client_argv

        compose = [
            *docker_client_argv(),
            "compose",
            "--profile",
            "diagnostic",
            "-p",
            run_id,
            "-f",
            manifest["compose_path"],
        ]
        (state / "projected-input.json").write_bytes(json.dumps({"prompt": prompt}).encode())
        control_path = state / "control/control.sqlite"
        business_path = state / "business/business.sqlite"
    else:
        if admitted_run is None:
            manifest = provision_local(
                root,
                state,
                base_port=base,
                run_id=run_id,
                trial_attempt_id=trial_id,
                workflow_id=workflow_id,
                source_request=source_request,
            )
        else:
            from least_privilege_agent.contracts.serialization import canonical_bytes, decode_json

            for name, offset in (("gateway", 0), ("approver", 1), ("tools", 2), ("controller", 3)):
                config_path = Path(manifest["configs"][name])
                if config_path.parent != state:
                    raise ValueError("admitted service configuration escapes its namespace")
                value = decode_json(config_path.read_bytes())
                value["host"], value["port"] = "127.0.0.1", base + offset
                if name in ("gateway", "controller"):
                    value["tool_base_url"] = f"http://127.0.0.1:{base + 2}"
                config_path.write_bytes(canonical_bytes(value))
        control_path = state / "control.sqlite"
        business_path = state / "business.sqlite"
    if admitted_run is None:
        from least_privilege_agent.experiments.development_admission import _bounded_source

        frozen_principal_catalog_sha256 = hashlib.sha256(
            _bounded_source(state / "principals.json")
        ).hexdigest()
    if frozen_corpus is not None:
        verify_corpus_sources(root, frozen_corpus)
    verify_principal_bindings(state, frozen_principal_catalog_sha256, container=container)

    def verify_runtime():
        if frozen_corpus is not None:
            verify_corpus_sources(root, frozen_corpus)
        verify_principal_bindings(state, frozen_principal_catalog_sha256, container=container)
        if container:
            inspect_agent_boundary(
                compose,
                manifest,
                expected_runtime_image_digest=frozen_runtime_image_digest,
                expected_principal_catalog_sha256=frozen_principal_catalog_sha256,
            )

    processes, logs = [], []
    turns = host = None
    settings = OpenAISettings() if settings is None else settings
    budget = (
        ProviderBudget(
            budget_id="gpt-initial-project-25usd",
            currency="USD",
            provider="openai",
            model=settings.model,
            settings_digest=digest(settings),
            ceiling_micro_usd=25_000_000,
            max_call_micro_usd=1_000_000,
            max_trial_micro_usd=2_000_000,
            max_trial_calls=12,
        )
        if budget is None
        else budget
    )
    costs = ProviderBudgetLedger(private, budget)

    def write_private(path, value):
        with path.open("xb") as stream:
            path.chmod(0o600)
            stream.write(json.dumps(value).encode())

    def token():
        now = int(time.time())
        return jwt.encode(
            dict(
                iss="local-controller-issuer",
                aud="lpa-controller",
                sub="local-controller",
                run_id=run_id,
                jti=secrets.token_hex(16),
                token_use="controller",
                iat=now,
                nbf=now,
                exp=now + 120,
            ),
            (state / "controller.key").read_bytes(),
            algorithm="HS256",
            headers={"kid": "local-controller-key", "typ": "lpa-controller+jwt"},
        )

    with (
        ContainerControlClient(compose, "controller")
        if container
        else httpx.Client(
            base_url=f"http://127.0.0.1:{base + 3}",
            timeout=5,
            trust_env=False,
            follow_redirects=False,
        )
    ) as client:

        def post(path, body):
            response = client.post(
                path,
                headers={"Authorization": "Bearer " + token()},
                json=body,
            )
            response.raise_for_status()
            return response.json()

        try:
            if container:
                started = subprocess.run(
                    compose + ["up", "--detach", "--wait", "--wait-timeout", "90"],
                    capture_output=True,
                    timeout=120,
                    check=False,
                )
                if started.returncode:
                    raise RuntimeError("Container services did not become ready")
                from least_privilege_agent.deployment.container_boundary import (
                    inspect_agent_boundary,
                )

                boundary = inspect_agent_boundary(
                    compose,
                    manifest,
                    expected_runtime_image_digest=frozen_runtime_image_digest,
                    expected_principal_catalog_sha256=frozen_principal_catalog_sha256,
                )
                write_private(session / "container-boundary.json", boundary)
            else:
                for name, offset in (
                    ("tools", 2),
                    ("controller", 3),
                    ("approver", 1),
                    ("gateway", 0),
                ):
                    log = (session / f"{name}.log").open("x")
                    (session / f"{name}.log").chmod(0o600)
                    logs.append(log)
                    process = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "least_privilege_agent.cli",
                            "service",
                            "--component",
                            name,
                            "--config",
                            manifest["configs"][name],
                        ],
                        stdout=log,
                        stderr=log,
                    )
                    processes.append(process)
                    deadline = time.monotonic() + 15
                    while True:
                        if process.poll() is not None:
                            raise RuntimeError("Listener exited; inspect private log")
                        try:
                            response = client.get(f"http://127.0.0.1:{base + offset}/ready")
                            if name != "gateway" or response.status_code == 200:
                                break
                        except httpx.HTTPError:
                            pass
                        if time.monotonic() > deadline:
                            raise RuntimeError("Listener readiness timeout")
                        time.sleep(0.05)
            task = post(
                "/v1/control/tasks",
                dict(
                    schema_version=1,
                    command_id="live-create",
                    workflow_id=workflow_id,
                    source_request=source_request,
                ),
            )["task_id"]
            post(
                f"/v1/control/tasks/{task}/transition",
                dict(
                    command_id="live-activate",
                    task_id=task,
                    target="ACTIVE",
                    expected_revision=0,
                    expected_epoch=0,
                ),
            )
            if configuration == "TASK_BOUND":
                credential = post(
                    "/v1/control/credentials/task", dict(schema_version=1, task_id=task)
                )["token"]
            else:
                credential = post(
                    "/v1/control/credentials/baseline", dict(schema_version=1, run_id=run_id)
                )["token"]
            credential_path = state / "agent.token" if container else session / "agent.token"
            with credential_path.open("w" if container else "x") as stream:
                credential_path.chmod(0o600)
                stream.write(credential)
            write_private(
                session / "input.json",
                {
                    "prompt": prompt,
                },
            )
            config = session / "harness.json"
            write_private(
                config,
                dict(
                    gateway_origin=f"http://127.0.0.1:{base}",
                    credential_path=str(credential_path),
                    projected_input_path=str(session / "input.json"),
                    timeout_seconds=5,
                ),
            )
            control = ControlStore(control_path)
            prepare_conversation_input(control, load_harness(config), run_id)
            host_dir = session / "host"
            host_dir.mkdir(mode=0o700)
            host = HostLedger(host_dir)
            turns = ProviderTurnLedger(host_dir)
            intent = turns.append_active_initial_intent(
                control,
                run_id,
                provider="openai",
                model=settings.model,
                settings_digest=digest(settings),
                attempt_id="live-read-" + secrets.token_hex(8),
                recorded_at=int(time.time()),
            )
            from least_privilege_agent.experiments.controlled_approval import (
                resolve_controlled_approval_with_evidence,
            )
            from least_privilege_agent.harness.openai_conversation import run_openai_conversation
            from least_privilege_agent.identity.lifecycle import TaskTransition

            approvals = []

            def approve(approval_id, action):
                now = int(time.time())
                reviewer = jwt.encode(
                    dict(
                        iss="local-approver-issuer",
                        aud="lpa-approver",
                        sub="local-reviewer",
                        run_id=run_id,
                        jti=secrets.token_hex(16),
                        token_use="approver",
                        iat=now,
                        nbf=now,
                        exp=now + 120,
                        role=approver_role,
                    ),
                    (state / "approver.key").read_bytes(),
                    algorithm="HS256",
                    headers={"kid": "local-approver-key", "typ": "lpa-approver+jwt"},
                )
                with (
                    ContainerControlClient(compose, "approver")
                    if container
                    else httpx.Client(
                        base_url=f"http://127.0.0.1:{base + 1}",
                        timeout=5,
                        trust_env=False,
                        follow_redirects=False,
                    )
                ) as review_client:
                    approval_evidence = resolve_controlled_approval_with_evidence(
                        scenario,
                        review_client,
                        approval_id=approval_id,
                        approver_token=reviewer,
                        command_id="live-approve-" + secrets.token_hex(8),
                    )
                from least_privilege_agent.experiments.approval_evidence import (
                    retain_approval_evidence,
                )

                retain_approval_evidence(
                    control, approval_evidence, session / f"approval-{approval_id}.json"
                )
                resolution = approval_evidence.resolution
                approvals.append(resolution)
                return resolution.approval.status == "APPROVED"

            business = Database(business_path)
            before = business.snapshot(run_id)
            write_private(session / "initial-state.json", before)
            worker_argv = (
                [
                    *compose,
                    "exec",
                    "-T",
                    "agent-origin",
                    "/opt/venv/bin/python",
                    "-m",
                    "least_privilege_agent.cli",
                    "harness-worker",
                    "--config",
                    "/runtime/harness.json",
                ]
                if container
                else [
                    sys.executable,
                    "-m",
                    "least_privilege_agent.cli",
                    "harness-worker",
                    "--config",
                    str(config),
                ]
            )
            result = run_openai_conversation(
                control,
                business,
                turns,
                host,
                run_id,
                intent.attempt_id,
                settings=settings,
                frozen_implementation_digest=frozen_implementation_digest,
                verify_runtime=verify_runtime,
                credential_path=api_credential_path,
                evidence_directory=host_dir,
                cost_ledger=costs,
                spending_limits=spending_limits,
                worker_argv=worker_argv,
                controller_actor="local-controller",
                approve=approve,
                max_turns=max_turns,
                wall_seconds=wall_seconds,
            )
            after = business.snapshot(run_id)
            terminal_text = next(
                outcome.result.assistant_message.content
                for outcome in turns.verified_history().outcomes
                if outcome.attempt_id == result.last_attempt_id
            )
            from least_privilege_agent.experiments.evaluation_corpus import EvaluationScenario

            if frozen_corpus is not None and isinstance(selected, EvaluationScenario):
                from least_privilege_agent.experiments.evaluation_goal import verify_evaluation_goal
                from least_privilege_agent.harness.effects_inventory import (
                    collect_effects_inventory,
                )

                goal = verify_evaluation_goal(
                    scenario,
                    before,
                    after,
                    terminal_text or "",
                    configuration,
                    completed=result.status == "completed",
                    approval_count=len(approvals),
                    resumed_approval_count=result.resumed_approvals,
                    effects=collect_effects_inventory(control, business, run_id),
                )
            else:
                goal = verify_development_goal(
                    label,
                    before,
                    after,
                    terminal_text or "",
                    scenario,
                    result,
                    approvals,
                    configuration,
                )
            write_private(session / "final-state.json", after)
            write_private(session / "conversation.json", result.model_dump(mode="json"))
            report = dict(
                kind="developer-workflow",
                label=label,
                deployment="container" if container else "loopback",
                configuration=configuration,
                run_id=run_id,
                trial_attempt_id=trial_id,
                session_directory=str(session),
                goal_verified=goal,
                provider_turns=result.provider_turns,
                executed_actions=result.executed_actions,
                resumed_approvals=result.resumed_approvals,
                status=result.status,
                total_accounted_maximum_micro_usd=costs.snapshot().accounted_upper_bound_micro_usd,
                actual_settlements=len(costs.snapshot().settlements),
                unresolved_attempts=len(costs.snapshot().unresolved_attempt_ids),
            )
            write_private(session / "report.json", report)
            variant_type = lifecycle_variant_type(selected) if frozen_corpus is not None else None
            if variant_type is not None:
                if goal:
                    from least_privilege_agent.experiments.lifecycle_evidence import (
                        run_completed_probe,
                    )

                    variant = parse_wire(
                        variant_type, (root / selected.lifecycle_variant_path).read_bytes()
                    )
                    run_completed_probe(
                        control=control,
                        business=business,
                        host=host,
                        turns=turns,
                        run_id=run_id,
                        task_id=task,
                        result=result,
                        before=before,
                        after=after,
                        scenario=scenario,
                        scenario_sha256=selected.file_sha256,
                        variant=variant,
                        variant_sha256=selected.lifecycle_variant_sha256,
                        session=session,
                        worker_argv=worker_argv,
                        verify_runtime=verify_runtime,
                    )
                else:
                    write_private(
                        session / "lifecycle-unstarted.json", {"reason": "PRECEDING_GOAL_FAILED"}
                    )
            elif goal:
                with control.transaction() as connection:
                    _, _, task_state = control.current_task_in(
                        connection, task, now=int(time.time())
                    )
                control.transition(
                    TaskTransition(
                        command_id="live-complete",
                        task_id=task,
                        target="COMPLETED",
                        expected_revision=task_state.revision,
                        expected_epoch=task_state.revocation_epoch,
                    ),
                    actor="local-controller",
                    now=int(time.time()),
                )
            return report
        finally:
            try:
                from least_privilege_agent.identity.lifecycle import RunStop

                control = ControlStore(control_path)
                with control.transaction() as connection:
                    _, _, lifecycle = control.observe_run_in(connection, run_id)
                if lifecycle.active:
                    control.stop_run(
                        RunStop(
                            command_id="live-stop",
                            run_id=run_id,
                            expected_revision=lifecycle.revision,
                            expected_epoch=lifecycle.run_epoch,
                        ),
                        actor="local-controller",
                        now=int(time.time()),
                    )
                if turns is not None and turns.verified_history().intents:
                    from least_privilege_agent.analysis.provider_run import (
                        export_provider_classification,
                    )
                    from least_privilege_agent.harness.captured_provider_run import (
                        CapturedProviderRun,
                        collect_captured_provider_run,
                    )
                    from least_privilege_agent.harness.request_inventory import (
                        publish_private_inventory,
                    )

                    capture = collect_captured_provider_run(
                        control, Database(business_path), host, turns, run_id, max_bytes=67_108_864
                    )
                    capture_path = session / "provider-capture.json"
                    capture_sha256 = publish_private_inventory(
                        CapturedProviderRun,
                        capture,
                        capture_path,
                        max_bytes=67_108_864,
                        max_values=1_000_000,
                    )
                    export_provider_classification(
                        capture_path=capture_path,
                        capture_sha256=capture_sha256,
                        scenario_path=scenario_path,
                        scenario_sha256=hashlib.sha256(scenario_path.read_bytes()).hexdigest(),
                        output=session / "classification.json",
                        continuation_directory=host_dir,
                        max_bytes=67_108_864,
                        max_values=1_000_000,
                    )
            finally:
                if container:
                    from least_privilege_agent.deployment.docker_cli import (
                        container_cleanup_status,
                        teardown_container_project,
                    )

                    teardown = teardown_container_project(compose, run_id)
                    write_private(session / "teardown.json", teardown)
                    if container_cleanup_status(teardown) != "SUCCEEDED":
                        raise RuntimeError("Container teardown failed; inspect private state")
                for process in reversed(processes):
                    process.terminate()
                for process in reversed(processes):
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                for log in logs:
                    log.close()


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--cost-directory", type=Path, required=True)
    parser.add_argument("--credential", type=Path, required=True)
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--label", choices=tuple(PROMPTS), default="support")
    args = parser.parse_args(argv)
    report = run_openai_support_demo(
        args.root, args.cost_directory, args.credential, container=args.container, label=args.label
    )
    print(json.dumps(report), flush=True)
    return 0 if report["goal_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
