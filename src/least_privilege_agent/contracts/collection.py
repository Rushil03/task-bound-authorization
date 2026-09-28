"""Complete, bounded collection membership evidence for trusted gateway policy."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, PositiveCount, VersionedModel
from least_privilege_agent.contracts.protocol import ResourceVersion

CollectionName = Literal["tickets", "customers", "employees", "files"]
COLLECTION_KIND = {
    "tickets": "ticket",
    "customers": "customer",
    "employees": "employee",
    "files": "file",
}
MAX_COLLECTION_MEMBERS = 127  # Plus collection marker fits the 128-selection execution bound.


class CollectionSnapshot(VersionedModel):
    run_id: Identifier
    fixture_hash: Digest
    collection: CollectionName
    version: PositiveCount
    members: Annotated[tuple[ResourceVersion, ...], Field(max_length=MAX_COLLECTION_MEMBERS)]

    @model_validator(mode="after")
    def complete_ordered_membership(self):
        ids = tuple(member.resource for member in self.members)
        if ids != tuple(sorted(set(ids))):
            raise ValueError("collection members must be distinct and ordered")
        kind = COLLECTION_KIND[self.collection]
        if any(not resource.startswith(kind + ":") for resource in ids):
            raise ValueError("collection contains a different resource kind")
        return self
