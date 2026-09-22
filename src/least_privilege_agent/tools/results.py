"""Strict output envelopes produced by the synthetic action registry."""

from typing import Annotated, Literal

from pydantic import Field, JsonValue, TypeAdapter, model_validator

from least_privilege_agent.contracts.actions import FieldName
from least_privilege_agent.contracts.base import Identifier, PositiveCount, ResourceID, StrictModel
from least_privilege_agent.contracts.protocol import ResourceVersion
from least_privilege_agent.contracts.serialization import canonical_bytes

from .models import DATA_MODELS


class RecordView(StrictModel):
    resource: ResourceID
    version: PositiveCount
    values: dict[FieldName, JsonValue]

    @model_validator(mode="after")
    def typed_projection(self):
        model = DATA_MODELS.get(self.resource.split(":")[0])
        if model is None:
            raise ValueError("a projected record must have a business resource type")
        for name, value in self.values.items():
            if name == "kind" or name not in model.model_fields:
                raise ValueError("unknown projected field")
            field = model.model_fields[name]
            annotation = (
                Annotated[field.annotation, *field.metadata] if field.metadata else field.annotation
            )
            TypeAdapter(annotation).validate_json(canonical_bytes(value), strict=True)
        return self


class ReadResult(StrictModel):
    type: Literal["read"] = "read"
    record: RecordView


class SearchResult(StrictModel):
    type: Literal["search"] = "search"
    records: tuple[RecordView, ...]
    next_cursor: Annotated[str, Field(max_length=512)] | None


class MutationResult(StrictModel):
    type: Literal["mutation"] = "mutation"
    changed: tuple[ResourceVersion, ...]


class MessageResult(StrictModel):
    type: Literal["message"] = "message"
    message_id: Identifier


class PaymentResult(StrictModel):
    type: Literal["payment"] = "payment"
    payment_id: Identifier
    changed: tuple[ResourceVersion, ...]
