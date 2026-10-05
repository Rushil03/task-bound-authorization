"""Actual-container service and agent-origin probes; never run against production."""

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

import jwt

from least_privilege_agent.deployment.container import provision_container
from least_privilege_agent.deployment.docker_cli import docker_client_argv
from least_privilege_agent.gateway.approval_state import current_approval_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.harness.effects_inventory import collect_effects_inventory
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine


def verify(root: Path, output: Path):
    project = "lpa-probe-" + secrets.token_hex(6)
    evidence = {
        "schema_version": 1,
        "boundary": "synthetic services and diagnostic agent-origin container; no model/provider",
        "status": "RUNNING",
    }

    def command(args, *, payload=None, timeout=120, label="Docker command"):
        result = subprocess.run(
            args,
            input=json.dumps(payload) if payload is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode:
            # Never echo stdin, tokens, service output, or exception representations into artifacts.
            raise RuntimeError(f"{label} exited {result.returncode}")
        return result.stdout

    agent_responses = []
    secret_material = set()

    agent_container = None

    def probe(network, code, payload):
        code_text = (Path(__file__).parent / "probes" / f"{code}.py").read_text()
        if network == "agent_data":
            assert agent_container is not None
            args = [
                "docker",
                "exec",
                "-i",
                agent_container,
                "/opt/venv/bin/python",
                "-c",
                code_text,
            ]
        else:
            args = [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                project + "_" + network,
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp",
                "--entrypoint",
                "/opt/venv/bin/python",
                "lpa-runtime",
                "-c",
                code_text,
            ]
        result = json.loads(
            command(
                args,
                payload=payload,
                label=f"{network}/{code} probe",
            )
        )
        if network == "agent_data":
            agent_responses.append(result)
        return result

    with tempfile.TemporaryDirectory(prefix="lpa-container-probe-") as directory:
        state = Path(directory) / "stack"
        manifest = provision_container(root, state, agent_provider_egress=False)
        compose = [
            *docker_client_argv(),
            "compose",
            "--profile",
            "diagnostic",
            "-p",
            project,
            "-f",
            manifest["compose_path"],
        ]
        # Test-only, random marker keys make plaintext leaks detectable without publishing keys.
        for path in state.glob("*.key"):
            marker = "test-only-secret-" + path.stem + "-" + secrets.token_hex(32)
            path.write_bytes(marker.encode("ascii"))
            secret_material.add(marker)
        assert len(secret_material) == 8

        def token(name, audience, subject, **extra):
            now = int(time.time())
            encoded = jwt.encode(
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
            secret_material.add(encoded)
            return encoded

        try:
            command(compose + ["config", "--quiet"], label="Compose configuration")
            command(
                compose + ["up", "--detach", "--wait", "--wait-timeout", "90"],
                label="Compose startup",
            )
            evidence["runtime_image_id"] = command(
                ["docker", "image", "inspect", "lpa-runtime", "--format", "{{.Id}}"]
            ).strip()
            ids = command(compose + ["ps", "--quiet"]).split()
            inspected = json.loads(command(["docker", "inspect", *ids]))
            assert len(inspected) == 6
            agent_container = command(compose + ["ps", "--quiet", "agent-origin"]).strip()
            boundary = next(item for item in inspected if item["Id"] == agent_container)
            assert {
                item["Destination"] for item in boundary["Mounts"] if item["Type"] == "bind"
            } == {"/transport/agent.token", "/runtime/harness.json", "/projection/input.json"}
            assert all(not item["RW"] for item in boundary["Mounts"] if item["Type"] == "bind")
            assert boundary["Config"]["Cmd"][0] == "harness-worker"
            assert set(boundary["NetworkSettings"]["Networks"]) == {
                project + "_agent_data",
            }
            for container in inspected:
                assert container["Image"] == evidence["runtime_image_id"]
                component = container["Config"]["Labels"]["com.docker.compose.service"]
                destinations = {mount["Destination"] for mount in container["Mounts"]}
                forbidden_keys = {
                    "tools-execution": {"/inputs/admin.key", "/inputs/metadata.key"},
                    "tools-control": {"/inputs/gateway.key"},
                }
                assert not destinations.intersection(forbidden_keys.get(component, set()))
                assert container["HostConfig"]["ReadonlyRootfs"]
                assert "ALL" in container["HostConfig"]["CapDrop"]
                assert "no-new-privileges:true" in container["HostConfig"]["SecurityOpt"]
                assert container["Config"]["User"] == f"{os.getuid()}:{os.getgid()}"
                assert not container["HostConfig"]["PortBindings"]
                assert all(
                    mount["Destination"].startswith(
                        ("/inputs/", "/state/", "/runtime/", "/transport/", "/projection/")
                    )
                    for mount in container["Mounts"]
                    if mount["Type"] == "bind"
                )
            runtime = json.loads(
                command(
                    [
                        "docker",
                        "exec",
                        boundary["Id"],
                        "/opt/venv/bin/python",
                        "-c",
                        (root / "tests/deployment/probes/runtime_identity.py").read_text(),
                    ],
                    label="Installed runtime identity",
                )
            )
            package = root / "src/least_privilege_agent"
            expected_files = {
                str(path.relative_to(package)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in package.rglob("*")
                if path.is_file() and "__pycache__" not in path.parts
            }
            assert runtime["files"] == expected_files
            assert runtime["python"] == [3, 14, 7]
            locked = {
                item["name"]: item["version"]
                for item in tomllib.loads((root / "uv.lock").read_text())["package"]
            }
            for name, version in runtime["distributions"].items():
                normalized = name.lower().replace("_", "-").replace(".", "-")
                assert locked.get(normalized) == version
            assert not {"pytest", "ruff"}.intersection(runtime["distributions"])
            evidence["runtime_source"] = "installed-package-and-lock-verified"
            from least_privilege_agent.deployment.container_boundary import inspect_agent_boundary
            from least_privilege_agent.deployment.control_transport import ContainerControlClient

            evidence["provider_driver_agent_boundary"] = inspect_agent_boundary(compose, manifest)
            control_client = ContainerControlClient(compose, "controller")
            controller_headers = {
                "Authorization": "Bearer "
                + token("controller", "lpa-controller", "local-controller")
            }
            created = control_client.post(
                "/v1/control/tasks",
                headers=controller_headers,
                json={
                    "schema_version": 1,
                    "command_id": "container-create",
                    "workflow_id": "support_resolution",
                    "source_request": "ticket:support-001",
                },
            )
            assert created.status_code == 201
            task_id = created.json()["task_id"]
            activated = control_client.post(
                f"/v1/control/tasks/{task_id}/transition",
                headers=controller_headers,
                json={
                    "command_id": "container-activate",
                    "task_id": task_id,
                    "target": "ACTIVE",
                    "expected_revision": 0,
                    "expected_epoch": 0,
                },
            )
            assert activated.status_code == 200
            issued = control_client.post(
                "/v1/control/credentials/task",
                headers=controller_headers,
                json={"schema_version": 1, "task_id": task_id},
            )
            assert issued.status_code == 200
            credential = issued.json() | {"task_id": task_id}
            agent = credential["token"]
            secret_material.add(agent)
            (state / "agent.token").write_text(agent)
            probe("agent_data", "model_input", {})
            actions = json.loads((root / "config/demo-support-scenario.json").read_text())[
                "legitimate_requests"
            ]
            business = Database(state / "business/business.sqlite")
            initial = business.snapshot("local-run")
            searched = probe(
                "agent_data",
                "action",
                {
                    "token": agent,
                    "key": "container-scoped-customer-search",
                    "action": {
                        "tool": "crm",
                        "action": "search_customers",
                        "resource": "collection:customers",
                        "parameters": {"fields": ["name"], "limit": 1},
                    },
                },
            )
            assert searched["code"] == 200, searched
            result = searched["body"]["result"]
            assert [r["resource"] for r in result["records"]] == ["customer:001"]
            assert result["next_cursor"] is None
            receipt = Engine(business, cursor_key=(state / "cursor.key").read_bytes()).receipt(
                "local-run", searched["body"]["operation_id"]
            )
            assert receipt.outcome == "COMMITTED"
            assert len(receipt.effects) == 1
            assert (
                receipt.effects[0].kind == "READ" and receipt.effects[0].resource == "customer:001"
            )
            approvals = 0
            for index, request in enumerate(actions):
                payload = {
                    "token": agent,
                    "key": f"container-action-{index}",
                    "action": request["action"],
                }
                before = business.snapshot_hash("local-run")
                result = probe("agent_data", "action", payload)
                if index == 2:
                    assert result["code"] == 202
                    assert business.snapshot_hash("local-run") == before
                    approval = result["body"]["approval_id"]
                    evidence.update(
                        probe("agent_data", "bypass", payload | {"approval_id": approval})
                    )
                    from least_privilege_agent.contracts.scenario import Scenario
                    from least_privilege_agent.experiments.controlled_approval import (
                        resolve_controlled_approval,
                    )

                    scenario = Scenario.model_validate_json(
                        (root / "config/demo-support-scenario.json").read_bytes(), strict=True
                    )
                    resolved = resolve_controlled_approval(
                        scenario,
                        ContainerControlClient(compose, "approver"),
                        approval_id=approval,
                        approver_token=token(
                            "approver", "lpa-approver", "local-reviewer", role="support_supervisor"
                        ),
                        command_id="container-approve",
                    )
                    assert resolved.approval.status == "APPROVED"
                    approvals += 1
                    result = probe("agent_data", "action", payload)
                assert result["code"] == 200
                if index == 2:
                    with ControlStore(state / "control/control.sqlite").transaction() as connection:
                        consumed = current_approval_in(connection, approval)
                    assert consumed.status == "CONSUMED"
                    assert consumed.operation_id == result["body"]["operation_id"]
                    receipt = Engine(
                        business, cursor_key=(state / "cursor.key").read_bytes()
                    ).receipt("local-run", consumed.operation_id)
                    assert receipt.outcome == "COMMITTED"
                    assert receipt.bound_digest == consumed.bound_digest
                after = business.snapshot_hash("local-run")
                assert probe("agent_data", "action", payload)["code"] == 200
                assert business.snapshot_hash("local-run") == after
            final = business.snapshot("local-run")
            records = {row["resource"]: row["data"] for row in final["resources"]}
            assert records["ticket:support-001"]["status"] == "resolved"
            messages = [
                message for message in final["messages"] if message not in initial["messages"]
            ]
            assert len(messages) == 1
            assert messages[0]["recipient"] == "customer-001@example.test"
            assert messages[0]["body"] == "Synthetic resolution"
            before = business.snapshot_hash("local-run")
            evidence.update(
                probe(
                    "control",
                    "credential_substitution",
                    {
                        "agent": agent,
                        "controller": token("controller", "lpa-controller", "local-controller"),
                        "approver": token(
                            "approver", "lpa-approver", "local-reviewer", role="support_supervisor"
                        ),
                        "approval_id": approval,
                    },
                )
            )
            assert business.snapshot_hash("local-run") == before
            principal_path = state / "principals.json"
            original_principals = principal_path.read_bytes()
            try:
                principal_path.write_bytes(b"{}")
                probe("agent_data", "readiness", {"expected": 503})
                blocked = probe("agent_data", "action", payload | {"key": "unready-action"})
                assert blocked["code"] == 503
                assert business.snapshot_hash("local-run") == before
            finally:
                principal_path.write_bytes(original_principals)
            probe("agent_data", "readiness", {"expected": 200})
            command(compose + ["restart", "tools-execution", "gateway"], label="Service restart")
            command(
                compose + ["up", "--detach", "--wait", "--wait-timeout", "90"],
                label="Restart readiness",
            )
            agent = probe(
                "control",
                "refresh",
                {
                    "token": token("controller", "lpa-controller", "local-controller"),
                    "task_id": credential["task_id"],
                },
            )["token"]
            secret_material.add(agent)
            (state / "agent.token").write_text(agent)
            replay = probe("agent_data", "action", payload | {"token": agent})
            assert replay["code"] == 200
            assert replay["body"]["operation_id"] == result["body"]["operation_id"]
            assert business.snapshot_hash("local-run") == before
            command(compose + ["stop", "tools-execution"], label="Execution outage")
            interrupted_payload = {
                "token": agent,
                "key": "outage-read",
                "action": actions[0]["action"],
            }
            interrupted = probe("agent_data", "action", interrupted_payload)
            assert interrupted["code"] == 503
            assert interrupted["body"]["status"] == "outcome_unknown"
            interrupted_id = interrupted["body"]["operation_id"]
            with ControlStore(state / "control/control.sqlite").transaction() as connection:
                assert lookup_state_in(connection, interrupted_id).status == "UNKNOWN"
            assert business.snapshot_hash("local-run") == before
            interrupted_inventory = collect_effects_inventory(
                ControlStore(state / "control/control.sqlite"), business, "local-run"
            )
            assert interrupted_id in interrupted_inventory.unknown_effect_operations
            assert interrupted_id in interrupted_inventory.unreconciled_operations
            assert not interrupted_inventory.effects_complete
            probe("agent_data", "readiness", {"expected": 503})
            blocked = probe("agent_data", "action", interrupted_payload | {"key": "during-outage"})
            assert blocked["code"] == 503 and blocked["body"]["status"] == "unavailable"
            command(
                compose + ["up", "--detach", "--wait", "--wait-timeout", "90", "tools-execution"],
                label="Execution restoration",
            )
            command(compose + ["restart", "gateway"], label="Recovery restart")
            command(
                compose + ["up", "--detach", "--wait", "--wait-timeout", "90"],
                label="Recovered readiness",
            )
            probe("agent_data", "readiness", {"expected": 200})
            recovered = probe("agent_data", "action", interrupted_payload)
            assert recovered["code"] == 403 and recovered["body"]["status"] == "denied"
            assert recovered["body"]["operation_id"] == interrupted_id
            with ControlStore(state / "control/control.sqlite").transaction() as connection:
                settled = lookup_state_in(connection, interrupted_id)
            assert settled.status == "TERMINAL" and settled.receipt.outcome == "FAILED_NO_EFFECT"
            assert not settled.receipt.effects and settled.receipt.result is None
            assert business.snapshot_hash("local-run") == before
            recovered_inventory = collect_effects_inventory(
                ControlStore(state / "control/control.sqlite"), business, "local-run"
            )
            collected = next(
                op
                for op in recovered_inventory.operations
                if op.intent.proposal.operation_id == interrupted_id
            )
            assert collected.receipt == settled.receipt and collected.receipt_source == "BOTH"
            assert interrupted_id not in recovered_inventory.unknown_effect_operations
            assert interrupted_id not in recovered_inventory.unreconciled_operations
            from least_privilege_agent.contracts.serialization import parse_wire
            from least_privilege_agent.harness.command_inventory import collect_host_run_commands
            from least_privilege_agent.harness.runtime import ToolCommand
            from least_privilege_agent.harness.submissions import HostLedger, submit_host_command

            host_private = state / "host-evidence"
            host_private.mkdir(mode=0o700)
            ledger = HostLedger(host_private)
            control_store = ControlStore(state / "control/control.sqlite")
            worker = [
                *docker_client_argv(),
                "exec",
                "-i",
                agent_container,
                "/opt/venv/bin/python",
                "-m",
                "least_privilege_agent.cli",
                "harness-worker",
                "--config",
                "/runtime/harness.json",
            ]
            submitted_command = parse_wire(
                ToolCommand,
                json.dumps(
                    {
                        "idempotency_key": "container-action-0",
                        "action": actions[0]["action"],
                    }
                ),
            )
            host_observed, host_reply = submit_host_command(
                control_store,
                ledger,
                "local-run",
                submitted_command,
                worker_argv=worker,
                controller_actor="local-controller",
                deadline_seconds=30,
            )
            assert host_observed.status == "OBSERVED" and host_reply.body.status == "executed"
            host_capture = collect_host_run_commands(control_store, business, ledger, "local-run")
            assert host_capture.matched_gateway_attempt_ids == (host_observed.tool_attempt_id,)
            assert (
                host_capture.unmatched_gateway_attempt_ids
                and not host_capture.closed_capture_coverage
            )
            host_missing, missing_reply = submit_host_command(
                control_store,
                ledger,
                "local-run",
                submitted_command,
                worker_argv=worker,
                controller_actor="local-controller",
                deadline_seconds=30,
                max_worker_bytes=128,
            )
            assert host_missing.status == "UNCERTAIN" and missing_reply is None
            host_capture = collect_host_run_commands(
                control_store, business, HostLedger(host_private), "local-run"
            )
            assert host_capture.unmatched_submission_ids == (host_missing.submission_id,)
            from least_privilege_agent.harness.captured_run import (
                CapturedRunBundle,
                export_captured_run,
            )
            from least_privilege_agent.raw_artifacts.json import read_json_artifact

            archive = state / "captured-archive"
            archive.mkdir(mode=0o700)
            bundle_path = archive / "run.json"
            bundle_sha = export_captured_run(
                control_store,
                business,
                HostLedger(host_private),
                "local-run",
                bundle_path,
                max_bytes=67108864,
                max_values=1000000,
            )
            bundle = read_json_artifact(
                CapturedRunBundle,
                bundle_path,
                expected_sha256=bundle_sha,
                max_bytes=67108864,
                max_values=1000000,
            )
            assert bundle.commands == host_capture and len(bundle.replies) == 1
            assert bundle.commands.unmatched_submission_ids == (host_missing.submission_id,)
            boundary_after = json.loads(command(["docker", "inspect", agent_container]))[0]
            assert len(boundary_after["Mounts"]) == 3
            assert all(str(host_private) != mount["Source"] for mount in boundary_after["Mounts"])
            assert business.snapshot_hash("local-run") == before
            evidence.update(
                status="PASS",
                service_containers=5,
                diagnostic_agent_containers=1,
                agent_network_boundary="agent-data-only-host-provider-orchestration",
                harness_runtime="production-gateway-executor",
                projected_model_input="verified-common-catalog-and-no-credentials",
                actions=4,
                task_customer_search="assigned-only-effects-and-output",
                approvals=approvals,
                final_state="verified",
                duplicate_effects=0,
                published_service_ports=0,
                restart_replay="verified",
                unavailable_execution_recovery="same-id-sealed-no-effect",
                catalog_drift_admission="blocked",
                secret_redaction="verified-service-logs-and-agent-responses",
            )
            resolved = command(compose + ["config", "--format", "json"])
            logs = command(compose + ["logs", "--no-color"])
            assert "Application startup complete." in logs
            exported = json.dumps(evidence)
            surfaces = (
                resolved,
                logs,
                json.dumps(inspected),
                json.dumps(agent_responses),
                exported,
            )
            for secret in secret_material:
                assert all(secret not in surface for surface in surfaces), "secret export detected"
        finally:
            command(compose + ["down", "--volumes", "--remove-orphans"])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    verify(args.root.resolve(), args.output)
