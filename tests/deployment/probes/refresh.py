import json
import sys

import httpx

p = json.load(sys.stdin)
with httpx.Client(base_url="http://172.30.13.30:8083", trust_env=False, timeout=5) as client:
    response = client.post(
        "/v1/control/credentials/task",
        headers={"Authorization": "Bearer " + p["token"]},
        json={"schema_version": 1, "task_id": p["task_id"]},
    )
    assert response.status_code == 200
print(json.dumps(response.json()))
