"""Validate the generated service inputs before the actual-container CI probe."""

import json
from pathlib import Path

import pytest
import yaml

from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.deployment.container import provision_container
from least_privilege_agent.gateway.approver_runtime import ApproverSettings
from least_privilege_agent.gateway.runtime import GatewaySettings
from least_privilege_agent.identity.controller_runtime import ControllerSettings
from least_privilege_agent.tools.runtime import Settings


@pytest.mark.gate_case("P06-CONTAINER-INPUTS")
@pytest.mark.gate_case("P06-MOUNTS")
@pytest.mark.gate_case("P06-NETWORK")
def test_container_manifest_has_private_service_specific_mounts(tmp_path):
    root = Path(__file__).parents[2]
    state = tmp_path / "stack"
    manifest = provision_container(root, state)
    compose = yaml.safe_load(Path(manifest["compose_path"]).read_text())
    assert set(compose["services"]) == {
        "gateway",
        "controller",
        "approver",
        "tools-execution",
        "tools-control",
        "agent-origin",
    }
    assert set(compose["networks"]) == {"agent_data", "tool_data", "control", "provider"}
    assert all(
        compose["networks"][name]["internal"] for name in ("agent_data", "tool_data", "control")
    )
    assert compose["networks"]["provider"]["internal"] is False
    boundary = compose["services"]["agent-origin"]
    assert boundary["profiles"] == ["diagnostic"]
    assert set(boundary["networks"]) == {"agent_data", "provider"}
    assert "environment" not in boundary and "ports" not in boundary
    assert boundary["command"][0] == "harness-worker"
    assert {item["target"] for item in boundary["volumes"]} == {
        "/transport/agent.token",
        "/runtime/harness.json",
        "/projection/input.json",
    }
    assert all(item["read_only"] for item in boundary["volumes"])
    expected_keys = {
        "gateway": {"task.key", "baseline.key", "gateway.key"},
        "controller": {"task.key", "baseline.key", "controller.key", "metadata.key"},
        "approver": {"approver.key"},
        "tools-execution": {"gateway.key", "cursor.key"},
        "tools-control": {"metadata.key", "admin.key", "cursor.key"},
    }
    models = {
        "gateway": GatewaySettings,
        "controller": ControllerSettings,
        "approver": ApproverSettings,
        "tools-execution": Settings,
        "tools-control": Settings,
    }
    for name, service in compose["services"].items():
        if name == "agent-origin":
            continue
        config_path = Path(manifest["configs"][name])
        settings = parse_wire(models[name], config_path.read_bytes())
        config = json.loads(config_path.read_bytes())
        assert settings.host != "0.0.0.0"
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert "ports" not in service and "environment" not in service
        mounts = service["volumes"]
        assert len({mount["target"] for mount in mounts}) == len(mounts)
        assert {
            Path(mount["source"]).name for mount in mounts if mount["target"].endswith(".key")
        } == expected_keys[name]
        for key, value in config.items():
            if key.endswith("_path"):
                target = Path(value)
                mount = next(
                    item
                    for item in mounts
                    if target == Path(item["target"]) or target.parent == Path(item["target"])
                )
                source = Path(mount["source"])
                assert source.exists()
                assert mount["read_only"] == (not mount["target"].startswith("/state/"))
        assert all(mount["bind"]["create_host_path"] is False for mount in mounts)
        if name.startswith("tools-"):
            assert settings.listener_plane == name.removeprefix("tools-")
    assert not (state / "tools.json").exists()
    assert (state / "business/business.sqlite").is_file()
    assert (state / "control/control.sqlite").is_file()
