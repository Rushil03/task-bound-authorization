import json
import sys

import httpx

p = json.load(sys.stdin)
checks = 0
with httpx.Client(trust_env=False, timeout=5) as client:
    for token in (p["agent"], p["controller"]):
        response = client.post(
            "http://172.30.13.40:8081/v1/approver/approvals/" + p["approval_id"] + "/decision",
            headers={"Authorization": "Bearer " + token},
            json={"schema_version": 1, "command_id": "wrong-authority", "decision": "APPROVED"},
        )
        assert response.status_code == 401
        checks += 1
    for token in (p["agent"], p["approver"]):
        for path in ("/v1/metadata", "/v1/runs/local-run/reset"):
            response = client.post(
                "http://172.30.13.20:8091" + path,
                headers={"Authorization": "Bearer " + token},
                json={},
            )
            assert response.status_code == 401
            checks += 1
print(json.dumps({"credential_substitutions_blocked": checks}))
