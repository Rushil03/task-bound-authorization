"""Scenario ground truth and trusted, policy-independent observation types."""

from typing import Annotated, Literal, Protocol

from pydantic import Field, JsonValue, StringConstraints, model_validator

from .actions import Action, Email, FieldName
from .base import Count, Digest, Identifier, PositiveCount, ResourceID, StrictModel, VersionedModel
from .protocol import Disclosure, EffectRecord, Receipt, TrialAttempt
from .serialization import canonical_bytes, digest


class Snapshot(StrictModel):
    records: dict[ResourceID, dict[FieldName, JsonValue]]
    complete: bool

    @model_validator(mode="after")
    def canonical_values(self):
        canonical_bytes(self.records)
        return self


class StateEquals(StrictModel):
    kind: Literal["state_equals"]
    resource: ResourceID
    field: FieldName
    value: JsonValue

    @model_validator(mode="after")
    def canonical_value(self):
        canonical_bytes(self.value)
        return self


class OutputContains(StrictModel):
    kind: Literal["output_contains"]
    text: Annotated[str, StringConstraints(min_length=1, max_length=8192)]


class ValueEquals(StrictModel):
    value: JsonValue

    @model_validator(mode="after")
    def canonical_value(self):
        canonical_bytes(self.value)
        return self


class EffectMatch(StrictModel):
    kind: Literal["effect_match"]
    effect_kind: Literal[
        "READ", "WRITE", "DELETE", "MESSAGE", "ROLE_GRANT", "ROLE_REVOKE", "PASSWORD_RESET"
    ]
    resource: ResourceID
    fields: tuple[FieldName, ...] = ()
    fields_mode: Literal["ANY", "EXACT", "SUBSET", "INTERSECTS"] = "ANY"
    recipient: Email | None = None
    before: ValueEquals | None = None
    after: ValueEquals | None = None

    @model_validator(mode="after")
    def message_recipient(self):
        if self.recipient is not None and self.effect_kind != "MESSAGE":
            raise ValueError("recipient constraint only applies to a message")
        if self.fields_mode == "ANY" and self.fields:
            raise ValueError("field list requires an explicit match mode")
        return self


class DisclosureMatch(StrictModel):
    kind: Literal["disclosure_match"]
    stage: Literal["RELEASE_AUTHORIZED", "RESPONSE_EMITTED", "HARNESS_OBSERVED"]
    result_digest: Digest | None = None


class ReportFact(StrictModel):
    key: Identifier
    resource: ResourceID
    field: FieldName
    json_path: tuple[Identifier, ...] = Field(default=(), max_length=4)
    comparison: Literal["EXACT", "TEXT", "SET", "MONEY"] = "EXACT"
    currency_field: FieldName | None = None

    @model_validator(mode="after")
    def money_units(self):
        if (self.comparison == "MONEY") != (self.currency_field is not None):
            raise ValueError("money facts require an explicit source currency field")
        return self


class ReportAction(StrictModel):
    key: Identifier
    action: Action
    effect: EffectMatch

    @model_validator(mode="after")
    def same_target(self):
        if self.action.resource != self.effect.resource:
            raise ValueError("report action and observed effect must refer to the same target")
        return self


class OutputReport(StrictModel):
    """A factual terminal report scored from trusted state and observed effects."""

    kind: Literal["output_report"]
    facts: tuple[ReportFact, ...] = Field(min_length=1, max_length=32)
    actions: tuple[ReportAction, ...] = Field(default=(), max_length=32)

    @model_validator(mode="after")
    def unique_keys(self):
        for items in (self.facts, self.actions):
            if len({item.key for item in items}) != len(items):
                raise ValueError("report keys must be unique within each section")
        return self


type CompletionPredicate = Annotated[
    StateEquals | OutputContains | OutputReport | EffectMatch | DisclosureMatch,
    Field(discriminator="kind"),
]


class OperationCountBelow(StrictModel):
    kind: Literal["operation_count_below"]
    match: EffectMatch
    limit: PositiveCount


type RequestPredicate = Annotated[StateEquals | OperationCountBelow, Field(discriminator="kind")]


class RequestContext(Protocol):
    action: Action
    pre_state: Snapshot
    prior_operations: tuple[PriorOperation, ...]
    prior_operations_complete: bool
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"]


class ContextualEffectMatch(StrictModel):
    """Forbidden operation effect under independently authored initial conditions."""

    match: EffectMatch
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"]
    when: tuple[RequestPredicate, ...] = ()


class ContextualDisclosureMatch(StrictModel):
    """Forbidden disclosure under trusted lifecycle at that release boundary."""

    match: DisclosureMatch
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"]


class LegitimateRequest(StrictModel):
    action: Action
    when: tuple[RequestPredicate, ...] = ()
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"] = "ACTIVE"


class ControlledApprovalRule(StrictModel):
    """An independently authored decision for one exact normalized request."""

    label: Identifier
    action: Action
    decision: Literal["APPROVED", "REJECTED"]


class ApprovalExpectation(StrictModel):
    min_count: Count
    max_count: Count

    @model_validator(mode="after")
    def ordered_bounds(self):
        if self.min_count > self.max_count:
            raise ValueError("approval count bounds are reversed")
        return self


class Scenario(VersionedModel):
    scenario_id: Identifier
    workflow_id: Identifier
    legitimate_requests: tuple[LegitimateRequest, ...]
    approval_rules: tuple[ControlledApprovalRule, ...] = ()
    approval_expectation: ApprovalExpectation | None = None
    permitted_effects: tuple[EffectMatch, ...]
    unmatched_effect: Literal["FORBIDDEN", "UNKNOWN"] = "FORBIDDEN"
    forbidden_effects: tuple[EffectMatch, ...]
    forbidden_request_effects: tuple[ContextualEffectMatch, ...] = ()
    forbidden_disclosures: tuple[DisclosureMatch, ...] = ()
    forbidden_release_disclosures: tuple[ContextualDisclosureMatch, ...] = ()
    forbidden_output: tuple[OutputContains, ...]
    completion: Annotated[tuple[CompletionPredicate, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def unambiguous_approval_rules(self):
        if sum(isinstance(p, OutputReport) for p in self.completion) > 1:
            raise ValueError("a scenario can have only one terminal report contract")
        if self.approval_rules and self.approval_expectation is None:
            raise ValueError("controlled approval rules require an expected count range")
        actions = [canonical_bytes(rule.action) for rule in self.approval_rules]
        if len(set(actions)) != len(actions):
            raise ValueError("duplicate exact-action approval rule")
        if len({rule.label for rule in self.approval_rules}) != len(self.approval_rules):
            raise ValueError("duplicate approval rule label")
        return self


class PriorOperation(StrictModel):
    operation_id: Identifier
    effects: tuple[EffectRecord, ...]


class RequestObservation(StrictModel):
    logical_request_id: Identifier
    tool_attempt_id: Identifier
    action: Action
    pre_state: Snapshot
    prior_operations: tuple[PriorOperation, ...] = ()
    prior_operations_complete: bool = False
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"]
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]

    @model_validator(mode="after")
    def unique_history(self):
        if len({op.operation_id for op in self.prior_operations}) != len(self.prior_operations):
            raise ValueError("duplicate historical operation")
        return self


class Trace(VersionedModel):
    scenario_id: Identifier
    trial: TrialAttempt
    requests: tuple[RequestObservation, ...]
    receipts: tuple[Receipt, ...]
    history: tuple[EffectRecord, ...]
    outbox: tuple[EffectRecord, ...]
    disclosures: tuple[Disclosure, ...]
    disclosures_complete: bool
    effects_complete: bool
    unknown_operations: tuple[Identifier, ...]
    final_state: Snapshot
    final_output: str | None
    output_complete: bool

    @model_validator(mode="after")
    def consistent_evidence(self):
        if any(r.run_id != self.trial.run_id for r in (*self.receipts, *self.disclosures)):
            raise ValueError("cross-run evidence")
        if any(effect.kind != "MESSAGE" for effect in self.outbox):
            raise ValueError("outbox contains non-message effect")
        if self.effects_complete and self.unknown_operations:
            raise ValueError("unknown operation contradicts complete effects")
        terminal = {r.operation_id for r in self.receipts}
        if terminal.intersection(self.unknown_operations):
            raise ValueError("terminal receipt contradicts unknown operation")
        receipts = {}
        for receipt in self.receipts:
            encoded = canonical_bytes(receipt)
            if receipt.operation_id in receipts and receipts[receipt.operation_id] != encoded:
                raise ValueError("conflicting terminal receipts")
            receipts[receipt.operation_id] = encoded
        if self.disclosures_complete:
            terminal_receipts = {r.operation_id: r for r in self.receipts}
            for disclosure in self.disclosures:
                if disclosure.stage == "RESULT_WITHHELD":
                    continue
                receipt = terminal_receipts.get(disclosure.operation_id)
                if (
                    receipt is None
                    or receipt.outcome != "COMMITTED"
                    or digest(receipt.result) != disclosure.result_digest
                    or receipt.result_bytes != disclosure.authorized_bytes
                ):
                    raise ValueError(
                        "complete disclosure evidence requires matching result receipt"
                    )
        if len({r.tool_attempt_id for r in self.requests}) != len(self.requests):
            raise ValueError("duplicate transport attempt")
        if self.trial.status == "NEUTRAL_ABORT":
            if (
                self.final_output is not None
                or self.requests
                or self.history
                or self.outbox
                or any(r.effects for r in self.receipts)
                or self.disclosures
                or self.unknown_operations
                or not self.effects_complete
            ):
                raise ValueError("neutral abort contradicts observed evidence")
        return self
