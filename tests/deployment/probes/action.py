import json
import subprocess
import sys

p = json.load(sys.stdin)
result = subprocess.run(
    [
        sys.executable,
        "-m",
        "least_privilege_agent.cli",
        "harness-action",
        "--config",
        "/runtime/harness.json",
    ],
    input=json.dumps({"idempotency_key": p["key"], "action": p["action"]}),
    capture_output=True,
    text=True,
    timeout=10,
    check=False,
)
assert result.returncode == 0, "harness transport failed"
print(result.stdout.strip())
