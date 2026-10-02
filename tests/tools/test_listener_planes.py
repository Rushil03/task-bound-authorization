"""Execution and control listener routes stay separate over real sockets."""

import json
import socket
import time
from contextlib import ExitStack
from threading import Thread

import httpx
import jwt
import pytest
import uvicorn

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.tools.runtime import Settings, load_runtime
from tests.tools.test_runtime import runtime_config as runtime_config


@pytest.mark.gate_case("P06-TOOL-LISTENERS")
def test_tool_execution_and_control_listeners_have_disjoint_authority(
    runtime_config, business_fixture, intent
):
    path, config, keys = runtime_config
    servers, threads, listeners = [], [], []
    now = int(time.time())

    def headers(purpose):
        token = jwt.encode(
            {
                "iss": config["issuer"],
                "aud": {
                    "gateway": "lpa-tool",
                    "metadata": "lpa-metadata",
                    "admin": "lpa-fixture-admin",
                }[purpose],
                "sub": "test-listener",
                "run_id": "run-one",
                "jti": f"test-{purpose}",
                "token_use": "service",
                "iat": now,
                "nbf": now,
                "exp": now + 60,
            },
            keys[purpose],
            algorithm="HS256",
            headers={"typ": "lpa-service+jwt", "kid": config[purpose + "_key_id"]},
        )
        return {"Authorization": "Bearer " + token, "Content-Type": "application/json"}

    try:
        with ExitStack() as stack:
            clients = {}
            for plane in ("execution", "control"):
                with pytest.raises(ValueError):
                    Settings.model_validate_json(json.dumps(config | {"listener_plane": plane}))
                scoped = config | {"listener_plane": plane}
                excluded = ("metadata", "admin") if plane == "execution" else ("gateway",)
                for purpose in excluded:
                    scoped.pop(purpose + "_key_path")
                    scoped.pop(purpose + "_key_id")
                path.write_text(json.dumps(scoped))
                app, settings = load_runtime(path)
                server = uvicorn.Server(
                    uvicorn.Config(
                        app,
                        host=settings.host,
                        access_log=False,
                        proxy_headers=False,
                        log_level="error",
                    )
                )
                servers.append(server)
                listener = socket.socket()
                listeners.append(listener)
                listener.bind(("127.0.0.1", 0))
                listener.listen(128)
                port = listener.getsockname()[1]
                thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
                threads.append(thread)
                thread.start()
                clients[plane] = stack.enter_context(
                    httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5, trust_env=False)
                )
                assert clients[plane].get("/health").status_code == 200
            execution, control = clients["execution"], clients["control"]
            fixture = canonical_bytes(business_fixture)
            assert (
                execution.post(
                    "/v1/runs/run-one/seed", content=fixture, headers=headers("admin")
                ).status_code
                == 404
            )
            assert (
                control.post(
                    "/v1/runs/run-one/seed", content=fixture, headers=headers("admin")
                ).status_code
                == 201
            )
            selection = {"schema_version": 1, "resources": ["ticket:support-001"]}
            assert (
                execution.post(
                    "/v1/metadata", json=selection, headers=headers("metadata")
                ).status_code
                == 404
            )
            assert (
                control.post(
                    "/v1/metadata", json=selection, headers=headers("metadata")
                ).status_code
                == 200
            )
            assert (
                control.post("/v1/metadata", json=selection, headers=headers("gateway")).status_code
                == 401
            )
            request = intent("write_file").model_dump(mode="json")
            request["proposal"]["created_at"] = now
            for name in ("admitted_at", "task_expires_at", "execution_deadline"):
                request[name] += now - 100
            operation = request["proposal"]["operation_id"]
            assert (
                control.post("/v1/operations", json=request, headers=headers("gateway")).status_code
                == 404
            )
            result = execution.post("/v1/operations", json=request, headers=headers("gateway"))
            assert result.status_code == 200, result.text
            assert result.json()["outcome"] == "COMMITTED"
            assert (
                execution.post(
                    "/v1/operations", json=request, headers=headers("metadata")
                ).status_code
                == 401
            )
            assert (
                control.get(f"/v1/operations/{operation}", headers=headers("gateway")).status_code
                == 404
            )
            assert (
                execution.get(f"/v1/operations/{operation}", headers=headers("gateway")).json()
                == result.json()
            )
            assert (
                control.post(
                    f"/v1/operations/{operation}/seal", json=request, headers=headers("gateway")
                ).status_code
                == 404
            )
            for method, endpoint in (("POST", "/stop"), ("POST", "/reset"), ("GET", "/archive")):
                assert (
                    execution.request(
                        method, "/v1/runs/run-one" + endpoint, headers=headers("admin")
                    ).status_code
                    == 404
                )
    finally:
        for server in servers:
            server.should_exit = True
        for thread in threads:
            thread.join(timeout=10)
            assert not thread.is_alive()

        for listener in listeners:
            listener.close()
