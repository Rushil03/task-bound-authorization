"""Classify every member of a complete baseline collection snapshot."""

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.collection import COLLECTION_KIND, CollectionSnapshot
from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.policy.projection import (
    ActionProjection,
    ClassifiedSelection,
    ProjectionDenied,
)
from least_privilege_agent.tools.actions import SEARCHES
from least_privilege_agent.tools.models import DEFAULT_FIELDS


def project_baseline_collection(
    snapshot: CollectionSnapshot, batches: tuple[MetadataResponse, ...], action
) -> ActionProjection:
    """Require exact classified metadata for every versioned member, including nonmatches.

    All batches must come from the caller's one business transaction. The caller
    later binds the marker and every member version into an immutable proposal.
    """
    try:
        snapshot = parse_wire(CollectionSnapshot, canonical_bytes(snapshot))
        action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
        if action.action not in SEARCHES or action.resource != f"collection:{snapshot.collection}":
            raise ProjectionDenied("search action differs from collection snapshot")
        kind = SEARCHES[action.action]
        if kind != COLLECTION_KIND[snapshot.collection]:
            raise ProjectionDenied("search kind differs from collection")
        if len(batches) > 8:
            raise ProjectionDenied("too many collection metadata batches")
        members = {member.resource: member.version for member in snapshot.members}
        records = {}
        for batch in batches:
            batch = parse_wire(MetadataResponse, canonical_bytes(batch))
            if batch.run_id != snapshot.run_id or batch.fixture_hash != snapshot.fixture_hash:
                raise ProjectionDenied("metadata belongs to another run or fixture")
            for record in batch.records:
                if record.resource in records or members.get(record.resource) != record.version:
                    raise ProjectionDenied("collection member metadata is missing or stale")
                records[record.resource] = record
        if set(records) != set(members):
            raise ProjectionDenied("collection member metadata is incomplete")
        selections = [
            ClassifiedSelection(resource=action.resource, read_fields=(), write_fields=())
        ]
        sensitivities = []
        for resource in sorted(records):
            record = records[resource]
            if record.kind != kind:
                raise ProjectionDenied("collection member kind differs")
            fields = tuple(sorted(action.parameters.fields or DEFAULT_FIELDS[kind]))
            for field in fields:
                label = record.field_sensitivity.get(field)
                if label is None:
                    raise ProjectionDenied("selected collection field lacks classification")
                sensitivities.append(label)
            sensitivities.append(record.sensitivity)
            selections.append(
                ClassifiedSelection(resource=resource, read_fields=fields, write_fields=())
            )
        return ActionProjection(
            action=ActionKey(tool=action.tool, action=action.action),
            target=action.resource,
            selections=tuple(selections),
            affected_sensitivities=tuple(sensitivities),
        )
    except (ValueError, TypeError, KeyError) as error:
        raise ProjectionDenied(
            "collection cannot preserve complete classified projection"
        ) from error
