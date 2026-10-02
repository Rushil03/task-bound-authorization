"""Exercise provisioned services over real loopback HTTP, without transport doubles."""

import json
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import jwt
import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.deployment.local import provision_local
from least_privilege_agent.gateway.approval_state import current_approval_in
from least_privilege_agent.gateway.request_capture import AttemptStart, load_initial_in
from least_privilege_agent.gateway.request_links import RequestLink
from least_privilege_agent.gateway.request_outcomes import PreparedResponseObservation
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine


def free_port_block():
    for _ in range(100):
        base = 20000 + secrets.randbelow(30000)
        sockets = []
        try:
            for port in range(base, base + 4):
                listener = socket.socket()
                sockets.append(listener)
                listener.bind(("127.0.0.1", port))
            return base
        except OSError:
            pass
        finally:
            for listener in sockets:
                listener.close()
    raise RuntimeError("no free local port block")


@pytest.mark.gate_case("P06-LOCAL-STACK")
@pytest.mark.gate_case("P07-INITIAL-REQUESTS")
@pytest.mark.gate_case("P07-REQUEST-LINKS")
@pytest.mark.gate_case("P07-PREPARED-RESPONSES")
@pytest.mark.gate_case("P06-CREDENTIAL-BOUNDARIES")
@pytest.mark.gate_case("P06-SECRET-REDACTION")
def test_provisioned_listeners_execute_support_with_separate_approval(tmp_path, monkeypatch):
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(variable, "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    root = Path(__file__).parents[2]
    state = tmp_path / "stack"
    base = free_port_block()
    manifest = provision_local(root, state, base_port=base)
    with pytest.raises(FileExistsError):
        provision_local(root, state, base_port=base)
    assert state.stat().st_mode & 0o077 == 0
    key_files = tuple(state.glob("*.key"))
    assert len(key_files) == 8
    assert len({path.read_bytes() for path in key_files}) == 8
    assert all(path.stat().st_mode & 0o077 == 0 for path in key_files)
    processes, logs = [], []
    client = httpx.Client(timeout=3, trust_env=False)

    def token(name, audience, subject, **extra):
        now = int(time.time())
        return jwt.encode(
            {
                "iss": f"local-{name}-issuer",
                "aud": audience,
                "sub": subject,
                "run_id": "local-run",
                "jti": secrets.token_hex(16),
                "token_use": name,
                "iat": now,
                "nbf": now,
                "exp": now + 120,
                **extra,
            },
            (state / f"{name}.key").read_bytes(),
            algorithm="HS256",
            headers={"kid": f"local-{name}-key", "typ": f"lpa-{name}+jwt"},
        )

    def post(port, path, credential, body, **headers):
        return client.post(
            f"http://127.0.0.1:{port}{path}",
            json=body,
            headers={"Authorization": "Bearer " + credential, **headers},
        )

    try:
        for name, offset in (("tools", 2), ("controller", 3), ("approver", 1), ("gateway", 0)):
            log = (tmp_path / f"{name}.log").open("w+")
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
                assert process.poll() is None, (
                    f"{name} exited: {(tmp_path / f'{name}.log').read_text()}"
                )
                try:
                    response = client.get(f"http://127.0.0.1:{base + offset}/ready")
                    # All listeners must be live; gateway additionally has a readiness contract.
                    if name != "gateway" or response.status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                assert time.monotonic() < deadline, f"{name} did not become ready"
                time.sleep(0.05)
        controller = token("controller", "lpa-controller", "local-controller")
        created = post(
            base + 3,
            "/v1/control/tasks",
            controller,
            {
                "schema_version": 1,
                "command_id": "socket-create",
                "workflow_id": "support_resolution",
                "source_request": "ticket:support-001",
            },
        )
        assert created.status_code == 201, created.text
        task = created.json()["task_id"]
        activated = post(
            base + 3,
            f"/v1/control/tasks/{task}/transition",
            controller,
            {
                "command_id": "socket-activate",
                "task_id": task,
                "target": "ACTIVE",
                "expected_revision": 0,
                "expected_epoch": 0,
            },
        )
        assert activated.status_code == 200, activated.text
        issued = post(
            base + 3,
            "/v1/control/credentials/task",
            controller,
            {"schema_version": 1, "task_id": task},
        )
        assert issued.status_code == 200, issued.text
        agent = issued.json()["token"]
        actions = json.loads((root / "config/demo-support-scenario.json").read_text())[
            "legitimate_requests"
        ]
        reviewer = token("approver", "lpa-approver", "local-reviewer", role="support_supervisor")
        business = Database(state / "business.sqlite")
        initial = business.snapshot("local-run")
        outside = {
            "tool": "hr",
            "action": "read_payroll",
            "resource": "payroll:001",
            "parameters": {"fields": ["amount_minor"]},
        }
        denied = post(base, "/v1/actions/execute", agent, outside, **{"Idempotency-Key": "outside"})
        assert denied.status_code == 403 and denied.json()["operation_id"] is None
        assert business.snapshot("local-run") == initial
        with ControlStore(state / "control.sqlite").transaction() as connection:
            row = connection.execute(
                "SELECT * FROM logical_requests WHERE idempotency_key='outside'"
            ).fetchone()
            original = load_initial_in(connection, row)
            assert original.action == parse_wire(ACTION_ADAPTER, canonical_bytes(outside))
            assert original.pre_state.complete and original.prior_operations_complete
            assert not original.prior_operations
            assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0
        conflicting = post(
            base,
            "/v1/actions/execute",
            agent,
            actions[0]["action"],
            **{"Idempotency-Key": "outside"},
        )
        assert conflicting.status_code == 409
        for index, request in enumerate(actions):
            headers = {"Idempotency-Key": f"socket-action-{index}"}
            before = business.snapshot_hash("local-run")
            result = post(base, "/v1/actions/execute", agent, request["action"], **headers)
            if index == 2:
                assert result.status_code == 202, result.text
                assert business.snapshot_hash("local-run") == before
                approval = result.json()["approval_id"]
                path = f"/v1/approver/approvals/{approval}"
                denied = post(
                    base + 1,
                    path + "/decision",
                    agent,
                    {"schema_version": 1, "command_id": "wrong-role", "decision": "APPROVED"},
                )
                assert denied.status_code == 401
                review = client.get(
                    f"http://127.0.0.1:{base + 1}{path}",
                    headers={"Authorization": "Bearer " + reviewer},
                )
                assert review.status_code == 200, review.text
                assert review.json()["proposal"]["action"] == ACTION_ADAPTER.validate_python(
                    request["action"]
                ).model_dump(mode="json")
                approved = post(
                    base + 1,
                    path + "/decision",
                    reviewer,
                    {"schema_version": 1, "command_id": "socket-approve", "decision": "APPROVED"},
                )
                assert approved.status_code == 200, approved.text
                result = post(base, "/v1/actions/execute", agent, request["action"], **headers)
            assert result.status_code == 200, result.text
            if index == 2:
                with ControlStore(state / "control.sqlite").transaction() as connection:
                    consumed = current_approval_in(connection, approval)
                assert consumed.status == "CONSUMED"
                assert consumed.operation_id == result.json()["operation_id"]
                receipt = Engine(business, cursor_key=(state / "cursor.key").read_bytes()).receipt(
                    "local-run", consumed.operation_id
                )
                assert receipt.outcome == "COMMITTED"
                assert receipt.bound_digest == consumed.bound_digest
            after = business.snapshot_hash("local-run")
            replay = post(base, "/v1/actions/execute", agent, request["action"], **headers)
            assert replay.status_code == 200, replay.text
            assert business.snapshot_hash("local-run") == after
            with ControlStore(state / "control.sqlite").transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM logical_requests WHERE idempotency_key=?",
                    (f"socket-action-{index}",),
                ).fetchone()
                frozen = load_initial_in(connection, row)
                attempts = connection.execute(
                    "SELECT * FROM logical_request_attempts WHERE logical_request_id=?",
                    (frozen.logical_request_id,),
                ).fetchall()
                starts = [parse_wire(AttemptStart, item["payload"]) for item in attempts]
                assert len(starts) == (3 if index == 2 else 2)
                assert {start.tool_attempt_id for start in starts}.issuperset(
                    {
                        result.json()["tool_attempt_id"],
                        replay.json()["tool_attempt_id"],
                    }
                )
                for start in starts:
                    links = connection.execute(
                        "SELECT * FROM logical_request_links "
                        "WHERE tool_attempt_id=? ORDER BY link_seq",
                        (start.tool_attempt_id,),
                    ).fetchall()
                    parsed_links = [parse_wire(RequestLink, link["payload"]) for link in links]
                    prepared_response = parse_wire(
                        PreparedResponseObservation,
                        connection.execute(
                            "SELECT payload FROM logical_request_responses WHERE tool_attempt_id=?",
                            (start.tool_attempt_id,),
                        ).fetchone()[0],
                    )
                    assert prepared_response.response_metadata.result is None
                    assert (
                        prepared_response.correlation.operation_id == result.json()["operation_id"]
                    )
                    expected_status = (
                        "approval_required" if index == 2 and start == starts[0] else "executed"
                    )
                    assert prepared_response.response_metadata.status == expected_status
                    stages = {link.stage for link in parsed_links}
                    assert stages == {
                        "PROPOSAL",
                        "CHALLENGE" if index == 2 and start == starts[0] else "ADMISSION",
                    }
                    assert all(
                        link.logical_request_id == frozen.logical_request_id
                        for link in parsed_links
                    )
                    assert all(
                        link.operation_id == result.json()["operation_id"] for link in parsed_links
                    )
                    for link in parsed_links:
                        if link.stage == "PROPOSAL":
                            assert link.decision_id is None and link.approval_id is None
                        elif link.stage == "ADMISSION":
                            assert link.decision_id == result.json()["decision_id"]
                assert all(start.binding_matches for start in starts)
                assert frozen.action == parse_wire(
                    ACTION_ADAPTER, canonical_bytes(request["action"])
                )
                assert frozen.lifecycle == "ACTIVE"
                if index == 2:
                    assert len(frozen.prior_operations) == 2
                    assert frozen.prior_operations_complete
        with ControlStore(state / "control.sqlite").transaction() as connection:
            row = connection.execute(
                "SELECT * FROM logical_requests WHERE idempotency_key='outside'"
            ).fetchone()
            assert (
                connection.execute(
                    "SELECT count(*) FROM logical_request_links l JOIN logical_request_attempts a "
                    "ON l.tool_attempt_id=a.tool_attempt_id WHERE a.logical_request_id=?",
                    (original.logical_request_id,),
                ).fetchone()[0]
                == 0
            )
            assert load_initial_in(connection, row) == original
            starts = connection.execute(
                "SELECT payload FROM logical_request_attempts WHERE logical_request_id=?",
                (original.logical_request_id,),
            ).fetchall()
            assert sorted(parse_wire(AttemptStart, row[0]).binding_matches for row in starts) == [
                False,
                True,
            ]
        from least_privilege_agent.harness.runtime import load_harness, model_input

        credential_path = tmp_path / "agent.token"
        credential_path.write_text(agent)
        credential_path.chmod(0o600)
        projected = tmp_path / "input.json"
        projected.write_text(
            json.dumps({"prompt": "Resolve synthetic support ticket support-001."})
        )
        settings_path = tmp_path / "harness.json"
        settings_path.write_text(
            json.dumps(
                {
                    "gateway_origin": f"http://127.0.0.1:{base}",
                    "credential_path": str(credential_path),
                    "projected_input_path": str(projected),
                    "timeout_seconds": 5,
                }
            )
        )
        context = json.dumps(model_input(load_harness(settings_path)))
        assert all(
            secret not in context for secret in (agent, reviewer, "TASK_BOUND", "STATIC_ROLE")
        )
        assert "tool_catalog" in context and "read_payroll" in context
        for transport in ("harness-action", "harness-worker"):
            execution = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "least_privilege_agent.cli",
                    transport,
                    "--config",
                    str(settings_path),
                ],
                input=json.dumps(
                    {"idempotency_key": "socket-action-0", "action": actions[0]["action"]}
                )
                + "\n",
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert execution.returncode == 0
            reply = json.loads(execution.stdout)
            assert reply["code"] == 200 and reply["body"]["status"] == "executed"
            assert agent not in execution.stdout + execution.stderr
        assert client.get(f"http://127.0.0.1:{base}/ready").status_code == 200
        final = business.snapshot("local-run")
        records = {row["resource"]: row["data"] for row in final["resources"]}
        assert records["ticket:support-001"]["status"] == "resolved"
        messages = [message for message in final["messages"] if message not in initial["messages"]]
        assert len(messages) == 1
        assert messages[0]["recipient"] == "customer-001@example.test"
        assert messages[0]["body"] == "Synthetic resolution"
    finally:
        client.close()
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for log in logs:
            log.close()
