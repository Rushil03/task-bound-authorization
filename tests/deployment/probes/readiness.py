import json
import sys

import httpx

p = json.load(sys.stdin)
with httpx.Client(base_url="http://172.30.11.10:8080", trust_env=False, timeout=5) as client:
    response = client.get("/ready")
    assert response.status_code == p["expected"]
print(json.dumps({"code": response.status_code}))
