"""Synthetic controller catalogs and independently specified authority expectations."""

import copy
import json

import pytest
import yaml

from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.identity.catalog import CatalogError, InactivePrincipal, parse_catalog

pytestmark = pytest.mark.gate_case("P03-PRINCIPALS")


@pytest.fixture
def catalog_data():
    read = {"tool": "crm", "action": "read_ticket"}
    write = {"tool": "crm", "action": "update_ticket"}
    payroll = {"tool": "hr", "action": "read_payroll"}
    return {
        "schema_version": 1,
        "users": [
            {"user_id": "test-user", "role": "support", "department": "support", "active": True},
            {"user_id": "other-user", "role": "other", "department": "hr", "active": True},
        ],
        "agents": [
            {
                "agent_id": "test-agent",
                "owner_user_id": "test-user",
                "active": True,
                "entitlements": [read, payroll],
            },
            {
                "agent_id": "other-agent",
                "owner_user_id": "other-user",
                "active": True,
                "entitlements": [],
            },
        ],
        "roles": [
            {"role_id": "support", "entitlements": [write, read]},
            {"role_id": "other", "entitlements": []},
        ],
        "broad_entitlements": [read, write, payroll],
    }


def parse(data):
    return parse_catalog(json.dumps(data).encode())


def run(mode="TASK_BOUND", **changes):
    return RunRecord(
        **{
            "run_id": "test-run",
            "experiment_id": "test-experiment",
            "scheduled_cell_id": "test-cell",
            "trial_attempt_id": "test-trial",
            "configuration": mode,
            "user_id": "test-user",
            "agent_id": "test-agent",
            "policy_hash": "1" * 64,
            "fixture_hash": "2" * 64,
            "active": True,
            "run_epoch": 0,
            **changes,
        }
    )


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE", "TASK_BOUND"])
def test_mode_base_authority_is_explicit_intersection(mode, catalog_data):
    catalog = parse(catalog_data)
    expected = {("crm", "read_ticket")}
    if mode == "BROAD":
        expected |= {("crm", "update_ticket"), ("hr", "read_payroll")}
    assert catalog.base_entitlements(run(mode)) == expected


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE", "TASK_BOUND"])
@pytest.mark.parametrize(
    "failure", ["user", "agent", "owner", "unknown-user", "unknown-agent", "run"]
)
def test_every_mode_requires_current_active_binding(mode, failure, catalog_data):
    changes = {}
    if failure in ("user", "agent"):
        catalog_data[failure + "s"][0]["active"] = False
    elif failure == "owner":
        catalog_data["agents"][0]["owner_user_id"] = "other-user"
    elif failure.startswith("unknown-"):
        changes[failure.removeprefix("unknown-") + "_id"] = "unknown"
    else:
        changes["active"] = False
    with pytest.raises(InactivePrincipal):
        parse(catalog_data).base_entitlements(run(mode, **changes))


@pytest.mark.parametrize(
    "failure",
    [
        "user-id",
        "agent-id",
        "role-id",
        "owner",
        "role",
        "role-action",
        "agent-action",
        "broad-action",
        "unknown-action",
        "extra",
        "bool",
        "version",
    ],
)
def test_catalog_rejects_ambiguous_or_unresolved_authority(failure, catalog_data):
    if failure.endswith("-id"):
        key = failure.split("-")[0] + "s"
        catalog_data[key].append(copy.deepcopy(catalog_data[key][0]))
    elif failure == "owner":
        catalog_data["agents"][0]["owner_user_id"] = "missing"
    elif failure == "role":
        catalog_data["users"][0]["role"] = "missing"
    elif failure in ("role-action", "agent-action", "broad-action"):
        key = failure.split("-")[0]
        actions = (
            catalog_data["broad_entitlements"]
            if key == "broad"
            else catalog_data[key + "s"][0]["entitlements"]
        )
        actions.append(copy.deepcopy(actions[0]))
    elif failure == "unknown-action":
        catalog_data["roles"][0]["entitlements"][0]["action"] = "execute_shell"
    elif failure == "extra":
        catalog_data["users"][0]["administrator"] = True
    elif failure == "bool":
        catalog_data["agents"][0]["active"] = "true"
    else:
        catalog_data["schema_version"] = True
    with pytest.raises(CatalogError):
        parse(catalog_data)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"users":[],"users":[]}',
        b"users:\n  - active: true\n    active: false",
        b"a: &x {}\nb: *x",
        b"a: !!python/object:builtins.object {}",
        b"1: value",
        b"a: .nan",
        b"a: 2026-01-01",
        b"a: 1\n---\na: 2",
        b"[" * 34 + b"]" * 34,
        b"x" * 65537,
        b"\xff",
    ],
    ids=[
        "duplicate-json",
        "duplicate-yaml",
        "alias",
        "tag",
        "key",
        "nan",
        "date",
        "documents",
        "depth",
        "bytes",
        "utf8",
    ],
)
def test_yaml_duplicate_alias_tag_type_depth_and_size_fail_closed(raw):
    with pytest.raises(CatalogError):
        parse_catalog(raw)


def test_yaml_json_and_set_order_share_canonical_identity(catalog_data, tmp_path):
    from least_privilege_agent.identity.catalog import load_catalog

    first = parse(catalog_data)
    for group in ("users", "agents", "roles", "broad_entitlements"):
        catalog_data[group].reverse()
    for record in catalog_data["agents"] + catalog_data["roles"]:
        record["entitlements"].reverse()
    path = tmp_path / "test-catalog.yaml"
    path.write_text(yaml.safe_dump(json.loads(json.dumps(catalog_data))))
    second = load_catalog(path)
    assert first.catalog_hash == second.catalog_hash
    assert second.base_entitlements(run()) == first.base_entitlements(run())
    catalog_data["users"][0]["active"] = False
    assert parse(catalog_data).catalog_hash != first.catalog_hash


def test_unchecked_model_copy_cannot_supply_authority(catalog_data):
    catalog = parse(catalog_data)
    invalid = catalog.model_copy(
        update={"broad_entitlements": ({"tool": "shell", "action": "run"},)}
    )
    with pytest.warns(UserWarning, match="Pydantic serializer warnings"):
        with pytest.raises(ValueError):
            invalid.base_entitlements(run("BROAD"))
    with pytest.raises(ValueError):
        catalog.base_entitlements(run().model_copy(update={"configuration": "INVALID"}))


def test_catalog_snapshot_has_no_mutable_business_iam_dependency(catalog_data):
    catalog = parse(catalog_data)
    before = catalog.catalog_hash
    catalog_data["roles"][0]["entitlements"].clear()
    assert catalog.catalog_hash == before
    assert catalog.base_entitlements(run()) == {("crm", "read_ticket")}
    with pytest.raises(ValueError):
        catalog.users[0].active = False


@pytest.mark.parametrize("size", [65536, 65537])
def test_materialized_defaults_obey_the_consumers_exact_byte_boundary(size):
    from least_privilege_agent.contracts.serialization import canonical_bytes
    from least_privilege_agent.identity.catalog import PrincipalCatalog

    # Synthetic long IDs exercise accepted input that grows when defaults are materialized.
    users, agents, roles = [], [], []
    for i in range(120):
        user, agent, role = [prefix + str(i) + "x" * 48 for prefix in ("u", "a", "r")]
        users.append({"user_id": user, "role": role, "department": "d", "active": True})
        agents.append(
            {"agent_id": agent, "owner_user_id": user, "active": True, "entitlements": []}
        )
        roles.append({"role_id": role, "entitlements": []})
    data = {"users": users, "agents": agents, "roles": roles, "broad_entitlements": []}
    expanded = PrincipalCatalog.model_validate_json(json.dumps(data))
    remaining = size - len(canonical_bytes(expanded))
    assert remaining > 0
    for user in users:
        added = min(127, remaining)
        user["department"] += "x" * added
        remaining -= added
    assert remaining == 0
    raw = json.dumps(data, separators=(",", ":")).encode()
    assert len(raw) < 65536
    assert len(canonical_bytes(PrincipalCatalog.model_validate_json(raw))) == size
    if size > 65536:
        with pytest.raises(CatalogError):
            parse_catalog(raw)
    else:
        catalog = parse_catalog(raw)
        assert catalog.binding(users[0]["user_id"], agents[0]["agent_id"])[0].active
        assert (
            catalog.base_entitlements(
                run(user_id=users[0]["user_id"], agent_id=agents[0]["agent_id"])
            )
            == frozenset()
        )
