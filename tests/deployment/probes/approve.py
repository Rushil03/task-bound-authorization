import json
import sys

import httpx

from least_privilege_agent.contracts.actions import ACTION_ADAPTER

p = json.load(sys.stdin)
with httpx.Client(base_url="http://172.30.13.40:8081", trust_env=False, timeout=5) as c:
    h = {"Authorization": "Bearer " + p["token"]}
    path = "/v1/approver/approvals/" + p["approval_id"]
    r = c.get(path, headers=h)
    assert r.status_code == 200, r.status_code
    assert r.json()["proposal"]["action"] == ACTION_ADAPTER.validate_python(p["action"]).model_dump(
        mode="json"
    )
    r = c.post(
        path + "/decision",
        headers=h,
        json={"schema_version": 1, "command_id": "container-approve", "decision": "APPROVED"},
    )
    assert r.status_code == 200, r.status_code
    print(json.dumps(r.json()))
