import json
import os
import socket
import subprocess
import sys
import time
from threading import Thread

import httpx2
import jwt
import pytest
import uvicorn

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.tools.runtime import load_runtime

pytestmark = pytest.mark.gate_case("P02-RECEIPTS")


@pytest.fixture
def runtime_config(tmp_path):
    paths = {}
    keys = {}
    for purpose in ("gateway", "metadata", "admin", "cursor"):
        path = tmp_path / (purpose + ".key")
        secret = os.urandom(32)
        path.write_bytes(secret)
        path.chmod(0o600)
        paths[purpose + "_key_path"] = str(path)
        keys[purpose] = secret
    config = {
        "database_path": str(tmp_path / "runtime.sqlite"),
        **paths,
        "issuer": "urn:test-only:runtime",
        "gateway_key_id": "test-gateway",
        "metadata_key_id": "test-metadata",
        "admin_key_id": "test-admin",
        "host": "127.0.0.1",
        "port": 8082,
    }
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(config))
    return path, config, keys


def test_configured_server_executes_over_real_loopback(runtime_config, business_fixture, intent):
    path, config, keys = runtime_config
    app, settings = load_runtime(path)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=settings.host,
            port=settings.port,
            access_log=False,
            proxy_headers=False,
            log_level="error",
        )
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            # A pre-listening socket queues the first connection; no sleep/poll-based readiness.
            with httpx2.Client(base_url=f"http://127.0.0.1:{port}", timeout=5) as client:
                assert client.get("/health").json() == {"status": "ready"}
                now = int(time.time())

                def bearer(purpose):
                    return "Bearer " + jwt.encode(
                        {
                            "iss": config["issuer"],
                            "aud": "lpa-tool" if purpose == "gateway" else "lpa-fixture-admin",
                            "sub": "test-runtime",
                            "run_id": "run-one",
                            "jti": "test-runtime-token",
                            "token_use": "service",
                            "iat": now,
                            "nbf": now,
                            "exp": now + 60,
                        },
                        keys[purpose],
                        algorithm="HS256",
                        headers={"typ": "lpa-service+jwt", "kid": config[purpose + "_key_id"]},
                    )

                seeded = client.post(
                    "/v1/runs/run-one/seed",
                    content=canonical_bytes(business_fixture),
                    headers={"authorization": bearer("admin"), "content-type": "application/json"},
                )
                assert seeded.status_code == 201
                request = intent("write_file").model_dump(mode="json")
                request["proposal"]["created_at"] = now
                for name in ("admitted_at", "task_expires_at", "execution_deadline"):
                    request[name] += now - 100
                result = client.post(
                    "/v1/operations",
                    content=canonical_bytes(request),
                    headers={
                        "authorization": bearer("gateway"),
                        "content-type": "application/json",
                    },
                )
                assert result.status_code == 200, result.text
                assert result.json()["outcome"] == "COMMITTED"
                found = client.get(
                    "/v1/operations/" + request["proposal"]["operation_id"],
                    headers={"authorization": bearer("gateway")},
                )
                assert found.json() == result.json()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


@pytest.mark.parametrize(
    "change",
    ["public-secret", "short-secret", "reused-secret", "relative-path", "hostname", "extra-key"],
)
def test_invalid_runtime_configuration_fails_before_database_creation(change, runtime_config):
    from pathlib import Path

    path, config, keys = runtime_config
    if change == "public-secret":
        Path(config["gateway_key_path"]).chmod(0o644)
    if change == "short-secret":
        Path(config["gateway_key_path"]).write_bytes(b"short")
    if change == "reused-secret":
        Path(config["cursor_key_path"]).write_bytes(keys["gateway"])
    if change == "relative-path":
        config["database_path"] = "relative.sqlite"
    if change == "hostname":
        config["host"] = "untrusted.example.test"
    if change == "extra-key":
        config["inline_secret"] = "never-accept"
    path.write_text(json.dumps(config))
    with pytest.raises(ValueError):
        load_runtime(path)
    assert not (path.parent / "runtime.sqlite").exists()


def test_cli_requires_explicit_valid_tools_configuration(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "least_privilege_agent.cli", "service", "--component", "tools"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "requires --config" in result.stderr
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "least_privilege_agent.cli",
            "service",
            "--component",
            "tools",
            "--config",
            str(tmp_path / "missing.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "no listener opened" in result.stderr
