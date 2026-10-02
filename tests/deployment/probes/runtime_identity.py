"""Test-only inspection of the installed production package, never model input."""

import hashlib
import json
import sys
from importlib.metadata import distributions
from pathlib import Path

import least_privilege_agent

package = Path(least_privilege_agent.__file__).parent
assert str(package).startswith("/opt/venv/") and not Path("/workspace").exists()
files = {
    str(path.relative_to(package)): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in package.rglob("*")
    if path.is_file() and "__pycache__" not in path.parts
}
print(
    json.dumps(
        {
            "files": files,
            "python": list(sys.version_info[:3]),
            "distributions": {dist.metadata["Name"]: dist.version for dist in distributions()},
        }
    )
)
