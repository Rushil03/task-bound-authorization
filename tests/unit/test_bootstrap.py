import importlib
import sys
from importlib.metadata import version

import pytest

pytestmark = pytest.mark.gate_case("P01-BOOTSTRAP")


@pytest.mark.gate_case("P06-CLEAN-CHECKOUT")
def test_supported_runtime_and_core_dependencies_import():
    assert sys.version_info[:2] == (3, 14)
    assert version("least-privilege-agent") == "0.1.0"
    for module in ("fastapi", "httpx", "pydantic", "jwt", "yaml", "sqlalchemy", "uvicorn"):
        importlib.import_module(module)


@pytest.mark.parametrize("entry", ["pilot", "evaluate", "analyze", "service"])
def test_entrypoints_reject_incomplete_inputs_before_reading_a_manifest(entry):
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "least_privilege_agent.cli",
            entry,
            "--manifest",
            "/missing/test-only.json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert ("requires" if entry in {"evaluate", "analyze"} else "not implemented") in result.stderr
