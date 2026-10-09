"""Small static dependency boundary check, not a sandbox for malicious Python."""

import ast
from pathlib import Path

ALLOWED_EXTERNAL = {
    "dataclasses",
    "typing",
    "hashlib",
    "json",
    "pydantic",
    "re",
    "unicodedata",
    "decimal",
}


def check(root: Path) -> list[str]:
    violations = []
    package = root / "src/least_privilege_agent"
    paths = sorted((*package.glob("oracle/**/*.py"), *package.glob("contracts/**/*.py")))
    if not paths:
        return ["oracle/contracts sources missing"]
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            modules = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    parts = list(path.relative_to(root / "src").with_suffix("").parts[:-1])
                    if node.level > len(parts):
                        violations.append(f"{path}:{node.lineno}: invalid relative import")
                        continue
                    module = ".".join(parts[: len(parts) - node.level + 1] + [module])
                modules = [module]
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"eval", "exec", "__import__", "compile"}:
                    violations.append(f"{path}:{node.lineno}: dynamic code/import")
            for module in modules:
                if module.split(".")[0] in ALLOWED_EXTERNAL:
                    continue
                if any(
                    module == prefix or module.startswith(prefix + ".")
                    for prefix in (
                        "least_privilege_agent.contracts",
                        "least_privilege_agent.oracle",
                    )
                ):
                    continue
                violations.append(f"{path}:{node.lineno}: forbidden dependency {module}")
    return violations


if __name__ == "__main__":
    problems = check(Path(__file__).resolve().parents[1])
    for problem in problems:
        print(problem)
    raise SystemExit(bool(problems))
