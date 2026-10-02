"""Validate current deployed evidence; independent human reproduction stays separate."""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from least_privilege_agent.raw_artifacts.json import read_json_artifact
from scripts.verify import GateError, compatible_evidence, dependency_manifest, git


class IsolationReport(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    schema_version: Literal[1]
    boundary: Literal["synthetic services and diagnostic agent-origin container; no model/provider"]
    status: Literal["PASS"]
    runtime_source: Literal["installed-package-and-lock-verified"]
    runtime_image_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    network_bypass: Literal["blocked"]
    host_bridge_service_ports: Literal["blocked-tested-addresses"]
    credentialless_action: Literal["blocked"]
    private_mounts: Literal["absent"]
    credential_substitutions_blocked: Literal[6]
    service_containers: Literal[5]
    diagnostic_agent_containers: Literal[1]
    agent_network_boundary: Literal["agent-data-plus-provider"]
    harness_runtime: Literal["production-gateway-executor"]
    projected_model_input: Literal["verified-common-catalog-and-no-credentials"]
    actions: Literal[3]
    approvals: Literal[1]
    final_state: Literal["verified"]
    duplicate_effects: Literal[0]
    published_service_ports: Literal[0]
    restart_replay: Literal["verified"]
    unavailable_execution_recovery: Literal["same-id-sealed-no-effect"]
    catalog_drift_admission: Literal["blocked"]
    secret_redaction: Literal["verified-service-logs-and-agent-responses"]

    @field_validator(
        "schema_version",
        "credential_substitutions_blocked",
        "service_containers",
        "diagnostic_agent_containers",
        "actions",
        "approvals",
        "duplicate_effects",
        "published_service_ports",
        mode="before",
    )
    @classmethod
    def integer_counts(cls, value):
        if type(value) is not int:
            raise ValueError("isolation proof counts require integers")
        return value


def verify(root):
    if git(root, "status", "--porcelain"):
        raise GateError("isolation acceptance requires a clean checkout")
    manifest = dependency_manifest(root)
    report_path = "artifacts/container/stack-probe.json"
    for path in (root / "artifacts/verification").glob("*/P06/*/gate.json"):
        try:
            evidence = json.loads(path.read_text())
            compatible_evidence(root, evidence, "P06", "container-stack", manifest)
            read_json_artifact(
                IsolationReport,
                root / report_path,
                expected_sha256=evidence["artifacts"][report_path],
                max_bytes=16_384,
                max_values=100,
            )
        except ValueError, KeyError, OSError:
            continue
        print("P06 deployed evidence verified; independent developer acceptance remains required")
        return
    raise GateError("missing, stale, changed, or incomplete deployed isolation evidence")


if __name__ == "__main__":
    verify(Path(__file__).resolve().parents[1])
