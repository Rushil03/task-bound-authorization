"""Validate current deployed evidence; independent human reproduction stays separate."""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from least_privilege_agent.raw_artifacts.json import read_json_artifact
from scripts.verify import GateError, compatible_evidence, dependency_manifest, git


class ProviderDriverAgentBoundary(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    container_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    image_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    service_images_verified: bool
    read_only_mount_targets: list[str] = Field(min_length=3, max_length=3)
    package_source_verified: Literal[True]
    network_roles: list[Literal["agent_data"]] = Field(min_length=1, max_length=1)
    network_isolation_verified: Literal[True]
    exact_mounts_verified: Literal[True]
    trusted_control_mounted: Literal[False]

    @field_validator(
        "service_images_verified",
        "package_source_verified",
        "network_isolation_verified",
        "exact_mounts_verified",
        "trusted_control_mounted",
        mode="before",
    )
    @classmethod
    def boolean_proofs(cls, value):
        if type(value) is not bool:
            raise ValueError("isolation proof flags require booleans")
        return value

    @field_validator("read_only_mount_targets")
    @classmethod
    def exact_mount_targets(cls, value):
        if set(value) != {
            "/projection/input.json",
            "/runtime/harness.json",
            "/transport/agent.token",
        }:
            raise ValueError("unexpected agent mount targets")
        return value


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
    agent_network_boundary: Literal["agent-data-only-host-provider-orchestration"]
    provider_driver_agent_boundary: ProviderDriverAgentBoundary
    harness_runtime: Literal["production-gateway-executor"]
    projected_model_input: Literal["verified-common-catalog-and-no-credentials"]
    actions: Literal[4]
    task_customer_search: Literal["assigned-only-effects-and-output"]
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

    @model_validator(mode="after")
    def matching_runtime_image(self):
        if self.provider_driver_agent_boundary.image_id != self.runtime_image_id:
            raise ValueError("agent image differs from verified runtime image")
        return self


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
