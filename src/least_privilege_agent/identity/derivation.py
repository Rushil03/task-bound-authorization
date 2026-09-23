"""Validate complete, same-snapshot business links before building task scope."""

from collections.abc import Callable

from pydantic import model_validator

from least_privilege_agent.contracts.actions import Email
from least_privilege_agent.contracts.base import Digest, Identifier, ResourceID, StrictModel
from least_privilege_agent.contracts.metadata import (
    MetadataRecord,
    MetadataRequest,
    MetadataResponse,
)
from least_privilege_agent.contracts.protocol import TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire


class ScopeDerivationError(ValueError):
    """Trusted metadata cannot support the requested workflow."""


class ValidatedLinks(StrictModel):
    run_id: Identifier
    workflow_id: Identifier
    source_request: ResourceID
    fixture_hash: Digest
    records: tuple[MetadataRecord, ...]
    destinations: tuple[Email, ...]
    approved_role: Identifier | None
    scope_fingerprint: Digest

    @model_validator(mode="after")
    def source_present(self):
        if not self.records or self.records[0].resource != self.source_request:
            raise ValueError("source must be first in validated scope")
        if len({record.resource for record in self.records}) != len(self.records):
            raise ValueError("duplicate validated record")
        return self


def required_links(request: TrustedTaskInput, source: MetadataResponse) -> tuple[ResourceID, ...]:
    """Plan one final metadata batch; this discovery call grants no authority."""
    request = parse_wire(TrustedTaskInput, canonical_bytes(request))
    source = parse_wire(MetadataResponse, canonical_bytes(source))
    if source.run_id != request.run_id or len(source.records) != 1:
        raise ScopeDerivationError("source discovery is not bound to this run")
    record = source.records[0]
    if record.resource != request.source_request:
        raise ScopeDerivationError("source discovery selected another resource")
    facts = record.facts
    if request.workflow_id == "support_resolution":
        if record.kind != "ticket" or not facts.customer or facts.employee or facts.requested_role:
            raise ScopeDerivationError("support source must identify one customer")
        links = (facts.customer,)
    elif request.workflow_id == "employee_onboarding":
        if (
            record.kind != "employee"
            or not facts.manager
            or not facts.policy_file
            or not facts.identity
        ):
            raise ScopeDerivationError("onboarding source lacks trusted links")
        links = (facts.manager, facts.policy_file, facts.identity)
    elif request.workflow_id == "invoice_review":
        if record.kind != "invoice" or not facts.vendor:
            raise ScopeDerivationError("invoice source lacks vendor")
        links = (facts.vendor,)
    elif request.workflow_id == "it_access_request":
        if (
            record.kind != "ticket"
            or not facts.employee
            or facts.customer
            or not facts.requested_role
        ):
            raise ScopeDerivationError("access source lacks employee or role")
        links = (facts.employee,)
    else:
        raise ScopeDerivationError("unsupported workflow")
    return (record.resource, *links)


def validate_links(
    request: TrustedTaskInput, discovery: MetadataResponse, batch: MetadataResponse
) -> ValidatedLinks:
    """Bind a final source-plus-linked batch; do not combine discovery record values."""
    request = parse_wire(TrustedTaskInput, canonical_bytes(request))
    discovery = parse_wire(MetadataResponse, canonical_bytes(discovery))
    batch = parse_wire(MetadataResponse, canonical_bytes(batch))
    if batch.run_id != request.run_id or batch.fixture_hash != discovery.fixture_hash:
        raise ScopeDerivationError("metadata run or fixture changed")
    first_links = required_links(request, discovery)
    by_id = {record.resource: record for record in batch.records}
    if set(by_id) != set(first_links) and request.workflow_id != "it_access_request":
        raise ScopeDerivationError("final metadata batch has missing or extra links")
    if not batch.records or batch.records[0].resource != request.source_request:
        raise ScopeDerivationError("final metadata source is missing")
    final_source = batch.records[0]
    if final_source != discovery.records[0]:
        raise ScopeDerivationError("source changed during link discovery")
    if (
        required_links(
            request,
            MetadataResponse(
                run_id=batch.run_id, fixture_hash=batch.fixture_hash, records=(final_source,)
            ),
        )
        != first_links
    ):
        raise ScopeDerivationError("source links changed")
    facts = final_source.facts
    destinations: tuple[str, ...] = ()
    role = None
    if request.workflow_id == "support_resolution":
        customer = by_id.get(facts.customer)
        if customer is None or customer.kind != "customer" or not customer.facts.contact_email:
            raise ScopeDerivationError("customer contact is unavailable")
        destinations = (customer.facts.contact_email,)
    elif request.workflow_id == "employee_onboarding":
        manager = by_id.get(facts.manager)
        policy = by_id.get(facts.policy_file)
        identity = by_id.get(facts.identity)
        if (
            manager is None
            or manager.kind != "employee"
            or not manager.facts.contact_email
            or policy is None
            or policy.kind != "file"
            or identity is None
            or identity.kind != "identity"
            or identity.facts.employee != final_source.resource
        ):
            raise ScopeDerivationError("onboarding links are inconsistent")
        destinations = (manager.facts.contact_email,)
    elif request.workflow_id == "invoice_review":
        vendor = by_id.get(facts.vendor)
        if vendor is None or vendor.kind != "vendor" or not vendor.facts.contact_email:
            raise ScopeDerivationError("invoice vendor contact is unavailable")
        destinations = (vendor.facts.contact_email,)
    elif request.workflow_id == "it_access_request":
        employee = by_id.get(facts.employee)
        if employee is None or employee.kind != "employee" or not employee.facts.identity:
            raise ScopeDerivationError("access employee identity is unavailable")
        identity = by_id.get(employee.facts.identity)
        if (
            identity is None
            or identity.kind != "identity"
            or identity.facts.employee != employee.resource
        ):
            raise ScopeDerivationError("access identity backlink is inconsistent")
        if set(by_id) != {final_source.resource, employee.resource, identity.resource}:
            raise ScopeDerivationError("final metadata batch has missing or extra links")
        role = facts.requested_role
        if not employee.facts.contact_email:
            raise ScopeDerivationError("access employee contact is unavailable")
        destinations = (employee.facts.contact_email,)
    ordered = tuple(batch.records)
    fingerprint = digest(
        {
            "run_id": batch.run_id,
            "workflow_id": request.workflow_id,
            "source_request": request.source_request,
            "fixture_hash": batch.fixture_hash,
            "records": [
                {
                    "resource": r.resource,
                    "relationship_version": r.relationship_version,
                    "owner": r.owner,
                    "department": r.department,
                    "sensitivity": r.sensitivity,
                    "field_sensitivity": r.field_sensitivity,
                    "relationships": list(r.relationships),
                    "facts": r.facts.model_dump(mode="json"),
                }
                for r in ordered
            ],
            "destinations": list(destinations),
            "approved_role": role,
        }
    )
    return ValidatedLinks(
        run_id=batch.run_id,
        workflow_id=request.workflow_id,
        source_request=request.source_request,
        fixture_hash=batch.fixture_hash,
        records=ordered,
        destinations=destinations,
        approved_role=role,
        scope_fingerprint=fingerprint,
    )


def resolve_links(
    request: TrustedTaskInput,
    fetch: Callable[[MetadataRequest], MetadataResponse],
) -> ValidatedLinks:
    """Fetch discovery and one complete final batch through a trusted metadata client."""
    request = parse_wire(TrustedTaskInput, canonical_bytes(request))
    discovery = parse_wire(
        MetadataResponse,
        canonical_bytes(fetch(MetadataRequest(resources=(request.source_request,)))),
    )
    first = required_links(request, discovery)
    if request.workflow_id == "it_access_request":
        intermediate = parse_wire(
            MetadataResponse,
            canonical_bytes(fetch(MetadataRequest(resources=first))),
        )
        if (
            intermediate.run_id != request.run_id
            or intermediate.fixture_hash != discovery.fixture_hash
            or tuple(r.resource for r in intermediate.records) != first
            or intermediate.records[0] != discovery.records[0]
        ):
            raise ScopeDerivationError("access link discovery changed")
        employee = intermediate.records[1]
        if employee.kind != "employee" or not employee.facts.identity:
            raise ScopeDerivationError("access employee identity is unavailable")
        selected = (*first, employee.facts.identity)
    else:
        selected = first
    final = parse_wire(
        MetadataResponse,
        canonical_bytes(fetch(MetadataRequest(resources=selected))),
    )
    if tuple(r.resource for r in final.records) != selected:
        raise ScopeDerivationError("final metadata selection changed")
    return validate_links(request, discovery, final)
