"""Rebind proposal preconditions to current versions within frozen task scope."""

from collections.abc import Callable

from pydantic import model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, StrictModel
from least_privilege_agent.contracts.metadata import (
    MetadataRecord,
    MetadataRequest,
    MetadataResponse,
)
from least_privilege_agent.contracts.protocol import ResourceVersion
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.derivation import ScopeDerivationError, validate_links


class ScopeChanged(ValueError):
    """Current trusted metadata no longer supports the frozen task scope."""


class CurrentScope(StrictModel):
    run_id: Identifier
    task_id: Identifier
    scope_fingerprint: Digest
    versions: tuple[ResourceVersion, ...]

    @model_validator(mode="after")
    def unique_versions(self):
        if len({item.resource for item in self.versions}) != len(self.versions):
            raise ValueError("duplicate current resource version")
        return self


def _authority_fields(record: MetadataRecord) -> dict:
    values = record.model_dump(mode="json")
    values.pop("version")
    values["facts"].pop("status")
    return values


def current_scope(compiled: CompiledTask, current: MetadataResponse) -> CurrentScope:
    """Use a fresh complete metadata batch; ordinary writes may advance versions.

    The caller must fetch current metadata under the gateway's admission
    synchronization contract. This comparison alone does not admit an action.
    """
    try:
        compiled = parse_wire(CompiledTask, canonical_bytes(compiled))
        current = parse_wire(MetadataResponse, canonical_bytes(current))
        provenance = compiled.provenance
        frozen = provenance.metadata
        if (
            current.run_id != compiled.task.run_id
            or current.fixture_hash != compiled.task.fixture_hash
            or tuple(r.resource for r in current.records)
            != tuple(r.resource for r in frozen.records)
        ):
            raise ScopeChanged("current metadata is outside frozen task scope")
        validated = validate_links(
            provenance.request,
            MetadataResponse(
                run_id=current.run_id,
                fixture_hash=current.fixture_hash,
                records=(current.records[0],),
            ),
            current,
        )
        if (
            validated.destinations != compiled.task.destinations
            and provenance.workflow_policy.recipient != "none"
        ) or (
            provenance.workflow_policy.derive_requested_role
            and validated.approved_role != compiled.task.approved_role
        ):
            raise ScopeChanged("current recipient or role differs from frozen task")
        for original, fresh in zip(frozen.records, current.records, strict=True):
            if fresh.version < original.version or _authority_fields(fresh) != _authority_fields(
                original
            ):
                raise ScopeChanged("current resource authority differs from frozen task")
        return CurrentScope(
            run_id=current.run_id,
            task_id=compiled.task.task_id,
            scope_fingerprint=provenance.scope_fingerprint,
            versions=tuple(
                ResourceVersion(resource=r.resource, version=r.version) for r in current.records
            ),
        )
    except (ValueError, ScopeDerivationError) as error:
        raise ScopeChanged("current metadata cannot preserve frozen task scope") from error


def refresh_scope(
    compiled: CompiledTask, fetch: Callable[[MetadataRequest], MetadataResponse]
) -> CurrentScope:
    """Fetch exactly the frozen resources through a trusted metadata client."""
    try:
        compiled = parse_wire(CompiledTask, canonical_bytes(compiled))
        selected = tuple(record.resource for record in compiled.provenance.metadata.records)
        response = fetch(MetadataRequest(resources=selected))
        return current_scope(compiled, response)
    except ValueError as error:
        raise ScopeChanged("current metadata cannot preserve frozen task scope") from error
