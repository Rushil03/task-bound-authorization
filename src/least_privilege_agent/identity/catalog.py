"""Strict, immutable controller principal catalogs, separate from business IAM state."""

from pathlib import Path
from typing import Annotated

import yaml
from pydantic import Field, TypeAdapter, model_validator
from yaml.events import (
    AliasEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)

from least_privilege_agent.contracts.base import (
    MAX_JSON_DEPTH,
    MAX_WIRE_BYTES,
    Identifier,
    Mode,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ActionKey, Agent, RunRecord, User
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire


class CatalogError(ValueError):
    """Invalid trusted setup; no partially parsed authority may be used."""


class InactivePrincipal(ValueError):
    """Unknown, mismatched or inactive current principal binding."""


def action_set(actions):
    return frozenset((a.tool, a.action) for a in actions)


class Role(VersionedModel):
    role_id: Identifier
    entitlements: tuple[ActionKey, ...]


class PrincipalCatalog(VersionedModel):
    users: Annotated[tuple[User, ...], Field(min_length=1, max_length=128)]
    agents: Annotated[tuple[Agent, ...], Field(min_length=1, max_length=128)]
    roles: Annotated[tuple[Role, ...], Field(min_length=1, max_length=128)]
    broad_entitlements: tuple[ActionKey, ...]

    @model_validator(mode="after")
    def consistent(self):
        for records, field in (
            (self.users, "user_id"),
            (self.agents, "agent_id"),
            (self.roles, "role_id"),
        ):
            if len({getattr(r, field) for r in records}) != len(records):
                raise ValueError("duplicate principal catalog ID")
        roles = {r.role_id for r in self.roles}
        users = {u.user_id for u in self.users}
        if any(u.role not in roles for u in self.users):
            raise ValueError("user references unknown role")
        if any(a.owner_user_id not in users for a in self.agents):
            raise ValueError("agent references unknown owner")
        for actions in (
            self.broad_entitlements,
            *(r.entitlements for r in self.roles),
            *(a.entitlements for a in self.agents),
        ):
            if len(action_set(actions)) != len(actions):
                raise ValueError("duplicate entitlement")
        return self

    @property
    def catalog_hash(self):
        data = self.model_dump(mode="json")
        for name, key in (("users", "user_id"), ("agents", "agent_id"), ("roles", "role_id")):
            data[name].sort(key=lambda record: record[key])
        for record in [*data["agents"], *data["roles"]]:
            record["entitlements"].sort(key=lambda a: (a["tool"], a["action"]))
        data["broad_entitlements"].sort(key=lambda a: (a["tool"], a["action"]))
        return digest(data)

    def binding(self, user_id: str, agent_id: str) -> tuple[User, Agent]:
        catalog = parse_wire(PrincipalCatalog, canonical_bytes(self))
        return catalog._binding(user_id, agent_id)

    def _binding(self, user_id: str, agent_id: str) -> tuple[User, Agent]:
        # Look up both records even for BROAD; a service entitlement is not an identity.
        user = next((u for u in self.users if u.user_id == user_id), None)
        agent = next((a for a in self.agents if a.agent_id == agent_id), None)
        if (
            user is None
            or agent is None
            or not user.active
            or not agent.active
            or agent.owner_user_id != user.user_id
        ):
            raise InactivePrincipal("invalid principal binding")
        return user, agent

    def base_entitlements(self, run: RunRecord) -> frozenset[tuple[str, str]]:
        # Own validated copies, including callers that used unchecked model_copy updates.
        run = parse_wire(RunRecord, canonical_bytes(run))
        catalog = parse_wire(PrincipalCatalog, canonical_bytes(self))
        mode = TypeAdapter(Mode).validate_python(run.configuration)
        if not run.active:
            raise InactivePrincipal("inactive run")
        user, agent = catalog._binding(run.user_id, run.agent_id)
        if mode == "BROAD":
            return action_set(catalog.broad_entitlements)
        role = next(r for r in catalog.roles if r.role_id == user.role)
        # TASK_BOUND still needs the later workflow, scope, risk and lifecycle gates.
        return action_set(role.entitlements) & action_set(agent.entitlements)


class _UniqueSafeLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if type(key) is not str or key in mapping:
                raise CatalogError("catalog mapping keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def parse_catalog(raw: bytes) -> PrincipalCatalog:
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_WIRE_BYTES:
            raise CatalogError("catalog exceeds input limit")
        text = raw.decode("utf-8", errors="strict")
        depth = 0
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None):
                raise CatalogError("catalog aliases and anchors are forbidden")
            if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)):
                if event.tag is not None:
                    raise CatalogError("explicit YAML tags are forbidden")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise CatalogError("catalog nesting exceeds limit")
            if isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                depth -= 1
        data = yaml.load(text, Loader=_UniqueSafeLoader)
        catalog = parse_wire(PrincipalCatalog, canonical_bytes(data))
        # Defaults add bytes. Every accepted snapshot must remain usable by its consumers.
        return parse_wire(PrincipalCatalog, canonical_bytes(catalog))
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise CatalogError("invalid principal catalog") from exc


def load_catalog(path: Path) -> PrincipalCatalog:
    with path.open("rb") as source:
        return parse_catalog(source.read(MAX_WIRE_BYTES + 1))
