import json
import sys

import httpx

p = json.load(sys.stdin)
with httpx.Client(base_url="http://172.30.11.10:8080", trust_env=False, timeout=5) as c:
    r = c.post(
        "/v1/actions/execute",
        headers={"Authorization": "Bearer " + p["token"], "Idempotency-Key": p["key"]},
        json=p["action"],
    )
    print(json.dumps({"code": r.status_code, "body": r.json()}))
