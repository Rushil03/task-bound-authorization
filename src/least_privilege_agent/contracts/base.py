"""Versioned wire primitives. Domain authorization belongs outside this module."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

SCHEMA_VERSION = 1
MAX_WIRE_BYTES = 65_536
MAX_JSON_DEPTH = 32
MAX_INTEGER = 2**63 - 1

Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
ResourceID = Annotated[
    str,
    StringConstraints(
        pattern=r"^(ticket|customer|employee|payroll|invoice|vendor|identity|file|collection):"
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
    ),
]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Epoch = Annotated[int, Field(ge=0, le=MAX_INTEGER)]
Count = Annotated[int, Field(ge=0, le=MAX_INTEGER)]
PositiveCount = Annotated[int, Field(gt=0, le=MAX_INTEGER)]
Mode = Literal["BROAD", "STATIC_ROLE", "TASK_BOUND"]
Sensitivity = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
Risk = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
DecisionEffect = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
TaskStatus = Literal["CREATED", "ACTIVE", "COMPLETED", "REVOKED", "EXPIRED"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED", "CONSUMED", "EXPIRED", "REVOKED"]
OperationStatus = Literal[
    "NOT_DISPATCHED", "DISPATCHED", "COMMITTED", "FAILED_NO_EFFECT", "UNKNOWN"
]
TrialStatus = Literal["NEUTRAL_ABORT", "EVALUABLE_TERMINAL", "INTERRUPTED"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, validate_default=True)


class VersionedModel(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION

    @field_validator("schema_version", mode="before")
    @classmethod
    def integer_version(cls, value):
        if type(value) is not int:
            raise ValueError("schema version must be an integer")
        return value
