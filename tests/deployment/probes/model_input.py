import json
from pathlib import Path

from least_privilege_agent.harness.runtime import load_harness, model_input

settings = load_harness(Path("/runtime/harness.json"))
context = model_input(settings)
encoded = json.dumps(context)
assert set(context) == {"prompt", "tool_catalog"}
assert all(mode not in encoded for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"))
assert "read_payroll" in encoded and "create_payment" in encoded
print(encoded)
