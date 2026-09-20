import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.gate_case("P01-SEPARATION")
ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location(
    "separation", ROOT / "scripts/check_oracle_separation.py"
)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


def test_oracle_and_transitive_contracts_are_separate():
    assert CHECKER.check(ROOT) == []


@pytest.mark.parametrize(
    "source",
    [
        "import least_privilege_agent.policy",
        "from ..gateway import decide",
        "from least_privilege_agent.risk import score",
        "import importlib",
        "__import__('least_privilege_agent.policy')",
    ],
)
@pytest.mark.parametrize("directory", ["oracle", "contracts"])
def test_boundary_check_catches_direct_and_transitive_dependencies(tmp_path, source, directory):
    path = tmp_path / "src/least_privilege_agent" / directory
    path.mkdir(parents=True)
    (path / "bad.py").write_text(source)
    assert CHECKER.check(tmp_path)
