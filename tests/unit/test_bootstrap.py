import importlib
import sys
from importlib.metadata import version

import pytest


@pytest.mark.gate_case("P01-BOOTSTRAP")
def test_supported_runtime_and_core_dependencies_import():
    assert sys.version_info[:2] == (3, 14)
    assert version("least-privilege-agent") == "0.1.0"
    for module in ("fastapi", "httpx", "pydantic", "jwt", "yaml", "sqlalchemy", "uvicorn"):
        importlib.import_module(module)
