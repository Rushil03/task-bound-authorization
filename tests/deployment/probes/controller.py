import json
import sys

import httpx

p = json.load(sys.stdin)
with httpx.Client(base_url="http://172.30.13.30:8083", trust_env=False, timeout=5) as c:
    h = {"Authorization": "Bearer " + p["token"]}
    r = c.post(
        "/v1/control/tasks",
        headers=h,
        json={
            "schema_version": 1,
            "command_id": "container-create",
            "workflow_id": "support_resolution",
            "source_request": "ticket:support-001",
        },
    )
    assert r.status_code == 201, r.status_code
    task = r.json()["task_id"]
    r = c.post(
        "/v1/control/tasks/" + task + "/transition",
        headers=h,
        json={
            "command_id": "container-activate",
            "task_id": task,
            "target": "ACTIVE",
            "expected_revision": 0,
            "expected_epoch": 0,
        },
    )
    assert r.status_code == 200, r.status_code
    r = c.post(
        "/v1/control/credentials/task", headers=h, json={"schema_version": 1, "task_id": task}
    )
    assert r.status_code == 200, r.status_code
    print(json.dumps(r.json() | {"task_id": task}))
