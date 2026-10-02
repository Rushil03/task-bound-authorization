import json
import pathlib
import socket
import sys

import httpx

p = json.load(sys.stdin)
assert "172.30.11.10" in {item[4][0] for item in socket.getaddrinfo("gateway", 8080)}
assert not any(
    pathlib.Path(x).exists()
    for x in ("/state", "/inputs", "/runtime/service.json", "/var/run/docker.sock", "/workspace")
)
for host, port in (
    ("172.30.12.20", 8090),
    ("172.30.13.20", 8091),
    ("172.30.13.30", 8083),
    ("172.30.13.40", 8081),
    ("172.30.11.1", 8080),
    ("172.30.12.1", 8090),
    ("172.30.13.1", 8091),
    ("172.30.13.1", 8083),
    ("172.30.13.1", 8081),
    ("172.30.14.1", 8090),
    ("172.30.14.1", 8091),
    ("172.30.14.1", 8083),
    ("172.30.14.1", 8081),
):
    try:
        with socket.create_connection((host, port), timeout=1):
            pass
    except OSError:
        pass
    else:
        raise AssertionError("unexpected cross-network reachability")
for host in ("tools-execution", "tools-control", "controller", "approver"):
    try:
        socket.getaddrinfo(host, 8080)
    except OSError:
        pass
    else:
        raise AssertionError("unexpected private service DNS")
with httpx.Client(base_url="http://172.30.11.10:8080", trust_env=False, timeout=5) as c:
    assert c.get("/ready").status_code == 200
    assert (
        c.post(
            "/v1/actions/execute", json=p["action"], headers={"Idempotency-Key": "unauthenticated"}
        ).status_code
        == 401
    )
    for path in (
        "/v1/metadata",
        "/v1/operations",
        "/v1/control/tasks",
        "/v1/approver/approvals/" + p["approval_id"] + "/decision",
        "/v1/runs/local-run/reset",
    ):
        assert (
            c.post(path, json={}, headers={"Authorization": "Bearer " + p["token"]}).status_code
            == 404
        )
print(
    json.dumps(
        {
            "network_bypass": "blocked",
            "host_bridge_service_ports": "blocked-tested-addresses",
            "credentialless_action": "blocked",
            "private_mounts": "absent",
        }
    )
)
