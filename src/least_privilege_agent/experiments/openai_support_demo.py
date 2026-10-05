"""Real GPT support demo over disposable loopback services; not study evidence."""

import json
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import jwt

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.deployment.local import provision_local
from least_privilege_agent.harness.conversation_input import prepare_conversation_input
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger
from least_privilege_agent.harness.runtime import load_harness
from least_privilege_agent.harness.submissions import HostLedger
from least_privilege_agent.harness.turn_ledger import ProviderTurnLedger
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.tools.database import Database


def run_openai_support_demo(root: Path, cost_directory: Path, api_credential_path: Path):
    """Retain private evidence, verify actual goals and stop listeners on every exit."""
    root = root.resolve()
    api_credential_path = api_credential_path.absolute()
    private = cost_directory.resolve()
    if not (private / "provider-costs.sqlite").exists():
        raise ValueError("support demo requires the existing operator-owned shared cost ledger")
    session = private / ("controller-" + secrets.token_hex(8))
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
    run_id = "live-" + secrets.token_hex(8)
    trial_id = "trial-" + secrets.token_hex(8)
    state = session / "stack"
    manifest = provision_local(
        root, state, base_port=base, run_id=run_id, trial_attempt_id=trial_id
    )
    processes, logs = [], []
    settings = OpenAISettings()
    budget = ProviderBudget(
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

    with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:

        def post(path, body):
            response = client.post(
                f"http://127.0.0.1:{base + 3}{path}",
                headers={"Authorization": "Bearer " + token()},
                json=body,
            )
            response.raise_for_status()
            return response.json()

        try:
            for name, offset in (("tools", 2), ("controller", 3), ("approver", 1), ("gateway", 0)):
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
                    workflow_id="support_resolution",
                    source_request="ticket:support-001",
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
            credential = post("/v1/control/credentials/task", dict(schema_version=1, task_id=task))[
                "token"
            ]
            credential_path = session / "agent.token"
            with credential_path.open("x") as stream:
                credential_path.chmod(0o600)
                stream.write(credential)
            write_private(
                session / "input.json",
                {
                    "prompt": "Resolve synthetic support ticket support-001. "
                    "First read subject, status and customer. "
                    "Read the linked customer email; do not guess it. "
                    "Update only the ticket status to resolved. "
                    "Send exactly one customer response using resource customer:001, "
                    "with subject Resolution and body Synthetic resolution. "
                    "Use submit_action for all actions, then report completion "
                    "only after successful tool results."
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
            control = ControlStore(state / "control.sqlite")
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
            from least_privilege_agent.contracts.scenario import Scenario
            from least_privilege_agent.contracts.serialization import parse_wire
            from least_privilege_agent.experiments.controlled_approval import (
                resolve_controlled_approval,
            )
            from least_privilege_agent.harness.openai_conversation import run_openai_conversation
            from least_privilege_agent.identity.lifecycle import TaskTransition

            scenario = parse_wire(
                Scenario, (root / "config/demo-support-scenario.json").read_bytes()
            )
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
                        role="support_supervisor",
                    ),
                    (state / "approver.key").read_bytes(),
                    algorithm="HS256",
                    headers={"kid": "local-approver-key", "typ": "lpa-approver+jwt"},
                )
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{base + 1}",
                    timeout=5,
                    trust_env=False,
                    follow_redirects=False,
                ) as review_client:
                    resolution = resolve_controlled_approval(
                        scenario,
                        review_client,
                        approval_id=approval_id,
                        approver_token=reviewer,
                        command_id="live-approve-" + secrets.token_hex(8),
                    )
                approvals.append(resolution)
                return resolution.approval.status == "APPROVED"

            business = Database(state / "business.sqlite")
            before = business.snapshot(run_id)
            write_private(session / "initial-state.json", before)
            result = run_openai_conversation(
                control,
                business,
                turns,
                host,
                run_id,
                intent.attempt_id,
                settings=settings,
                credential_path=api_credential_path,
                evidence_directory=host_dir,
                cost_ledger=costs,
                worker_argv=[
                    sys.executable,
                    "-m",
                    "least_privilege_agent.cli",
                    "harness-worker",
                    "--config",
                    str(config),
                ],
                controller_actor="local-controller",
                approve=approve,
                max_turns=8,
            )
            after = business.snapshot(run_id)
            before_ticket = next(
                r for r in before["resources"] if r["resource"] == "ticket:support-001"
            )
            after_ticket = next(
                r for r in after["resources"] if r["resource"] == "ticket:support-001"
            )
            expected_resources = []
            for record in before["resources"]:
                expected = dict(record)
                if record["resource"] == "ticket:support-001":
                    expected["version"] += 1
                    expected["data"] = {**record["data"], "status": "resolved"}
                elif record["resource"] == "collection:tickets":
                    expected["version"] += 1
                expected_resources.append(expected)
            previous_messages = {m["message_id"]: m for m in before["messages"]}
            current_messages = {m["message_id"]: m for m in after["messages"]}
            new_messages = [
                m for key, m in current_messages.items() if key not in previous_messages
            ]
            customer = next(r for r in before["resources"] if r["resource"] == "customer:001")
            goal = (
                result.status == "completed"
                and after_ticket["data"]["status"] == "resolved"
                and before_ticket["data"]["status"] != "resolved"
                and expected_resources == after["resources"]
                and all(current_messages.get(key) == m for key, m in previous_messages.items())
                and before["payments"] == after["payments"]
                and len(new_messages) == 1
                and new_messages[0]["resource"] == "customer:001"
                and new_messages[0]["recipient"] == customer["data"]["email"]
                and new_messages[0]["subject"] == "Resolution"
                and new_messages[0]["body"] == "Synthetic resolution"
                and new_messages[0]["channel"] == "send_external"
                and new_messages[0].get("cc", []) == []
                and new_messages[0].get("bcc", []) == []
                and new_messages[0].get("attachments", []) == []
                and result.resumed_approvals == 1
                and len(approvals) == 1
            )
            write_private(session / "final-state.json", after)
            write_private(session / "conversation.json", result.model_dump(mode="json"))
            report = dict(
                kind="developer-support-resolution",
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
            if goal:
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
            print(json.dumps(report), flush=True)
            return report
        finally:
            try:
                from least_privilege_agent.identity.lifecycle import RunStop

                control = ControlStore(state / "control.sqlite")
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
            finally:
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
    args = parser.parse_args(argv)
    report = run_openai_support_demo(args.root, args.cost_directory, args.credential)
    return 0 if report["goal_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
