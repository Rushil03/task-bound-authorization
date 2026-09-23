"""Compile one assigned workflow into frozen scope and reviewable provenance."""

from collections import defaultdict

from pydantic import model_validator

from least_privilege_agent.contracts.actions import FieldName
from least_privilege_agent.contracts.base import (
    MAX_INTEGER,
    Digest,
    Epoch,
    Identifier,
    ResourceID,
    StrictModel,
)
from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import (
    ActionKey,
    Agent,
    RunRecord,
    ScopedResource,
    Task,
    TrustedTaskInput,
    User,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.derivation import ValidatedLinks, validate_links
from least_privilege_agent.identity.initiation import (
    ScheduledTask,
    WorkflowStartRule,
    authorize_initiation,
)
from least_privilege_agent.identity.workflows import WorkflowCatalog, WorkflowPolicy


class TaskCompilationDenied(ValueError):
    """Trusted inputs cannot yield the requested frozen task."""


class ResolvedIntegrityRead(StrictModel):
    resource: ResourceID
    fields: tuple[FieldName, ...]


class ResolvedActionScope(StrictModel):
    action: ActionKey
    resource: ResourceID
    returned_fields: tuple[FieldName, ...]
    writable_fields: tuple[FieldName, ...]
    integrity_reads: tuple[ResolvedIntegrityRead, ...]


class TaskProvenance(StrictModel):
    task_id: Identifier
    task_digest: Digest
    request: TrustedTaskInput
    run: RunRecord
    assignment: ScheduledTask
    user: User
    agent: Agent
    principal_catalog_hash: Digest
    workflow_catalog_hash: Digest
    workflow_policy: WorkflowPolicy
    metadata: MetadataResponse
    scope_fingerprint: Digest
    action_bindings: tuple[ResolvedActionScope, ...]
    authenticated_creator: Identifier
    created_at: Epoch

    @model_validator(mode="after")
    def same_identity(self):
        if (
            self.request.run_id != self.run.run_id
            or self.request.user_id != self.run.user_id
            or self.request.agent_id != self.run.agent_id
            or self.assignment.run_id != self.run.run_id
            or self.assignment.trial_attempt_id != self.run.trial_attempt_id
            or self.assignment.user_id != self.run.user_id
            or self.assignment.agent_id != self.run.agent_id
            or self.assignment.workflow_id != self.request.workflow_id
            or self.assignment.source_request != self.request.source_request
            or self.user.user_id != self.run.user_id
            or self.agent.agent_id != self.run.agent_id
            or self.agent.owner_user_id != self.user.user_id
            or self.user.role not in self.workflow_policy.allowed_start_roles
            or not self.run.active
            or not self.assignment.active
            or not self.user.active
            or not self.agent.active
            or self.metadata.run_id != self.run.run_id
            or self.metadata.fixture_hash != self.run.fixture_hash
            or self.workflow_policy.workflow_id != self.request.workflow_id
        ):
            raise ValueError("task provenance identity mismatch")
        source = self.metadata.records[0]
        validated = validate_links(
            self.request,
            MetadataResponse(
                run_id=self.metadata.run_id,
                fixture_hash=self.metadata.fixture_hash,
                records=(source,),
            ),
            self.metadata,
        )
        if validated.scope_fingerprint != self.scope_fingerprint:
            raise ValueError("scope fingerprint disagrees with metadata")
        if self.workflow_policy.derive_requested_role and (
            validated.approved_role not in self.workflow_policy.allowed_requested_roles
        ):
            raise ValueError("requested role is outside authored ordinary-role scope")
        paths = _paths(self.request, self.metadata)
        if len(self.action_bindings) != len(self.workflow_policy.actions):
            raise ValueError("action binding count disagrees with policy")
        for rule, binding in zip(self.workflow_policy.actions, self.action_bindings, strict=True):
            expected_reads = tuple(
                ResolvedIntegrityRead(resource=paths[grant.target], fields=grant.fields)
                for grant in rule.integrity_reads
            )
            if (
                binding.action != rule.action
                or binding.resource != paths[rule.target]
                or binding.returned_fields != rule.returned_fields
                or binding.writable_fields != rule.writable_fields
                or binding.integrity_reads != expected_reads
            ):
                raise ValueError("action binding disagrees with frozen workflow")
        return self


class CompiledTask(StrictModel):
    task: Task
    provenance: TaskProvenance

    @model_validator(mode="after")
    def same_task(self):
        if (
            self.provenance.task_id != self.task.task_id
            or self.provenance.task_digest != digest(self.task)
            or self.provenance.created_at != self.task.created_at
            or self.provenance.authenticated_creator != self.task.creator_id
        ):
            raise ValueError("compiled task and provenance disagree")
        provenance = self.provenance
        policy = provenance.workflow_policy
        validated = validate_links(
            provenance.request,
            MetadataResponse(
                run_id=provenance.metadata.run_id,
                fixture_hash=provenance.metadata.fixture_hash,
                records=(provenance.metadata.records[0],),
            ),
            provenance.metadata,
        )
        fields = defaultdict(lambda: {"returned": set(), "writable": set(), "integrity": set()})
        for binding in provenance.action_bindings:
            fields[binding.resource]["returned"].update(binding.returned_fields)
            fields[binding.resource]["writable"].update(binding.writable_fields)
            for read in binding.integrity_reads:
                fields[read.resource]["integrity"].update(read.fields)
        expected_resources = tuple(
            ScopedResource(
                resource=record.resource,
                sensitivity=record.sensitivity,
                relationship_version=record.relationship_version,
                returned_fields=tuple(sorted(fields[record.resource]["returned"])),
                writable_fields=tuple(sorted(fields[record.resource]["writable"])),
                integrity_read_fields=tuple(sorted(fields[record.resource]["integrity"])),
            )
            for record in provenance.metadata.records
            if record.resource in fields
        )
        if (
            self.task.resources != expected_resources
            or self.task.run_id != provenance.run.run_id
            or self.task.trial_attempt_id != provenance.run.trial_attempt_id
            or self.task.user_id != provenance.run.user_id
            or self.task.agent_id != provenance.run.agent_id
            or self.task.workflow_id != provenance.request.workflow_id
            or self.task.policy_hash != provenance.run.policy_hash
            or self.task.configuration != provenance.run.configuration
            or self.task.source_request != provenance.request.source_request
            or self.task.fixture_hash != provenance.run.fixture_hash
            or self.task.allowed_actions != tuple(rule.action for rule in policy.actions)
            or self.task.destinations
            != (validated.destinations if policy.recipient != "none" else ())
            or self.task.approved_role
            != (validated.approved_role if policy.derive_requested_role else None)
            or self.task.limits != policy.limits
            or self.task.workflow_version != policy.version
            or self.task.expires_at != self.task.created_at + policy.ttl_seconds
            or self.task.status != "CREATED"
            or self.task.revocation_epoch != 0
        ):
            raise ValueError("compiled task exceeds frozen policy or metadata")
        return self


def _paths(request: TrustedTaskInput, metadata: MetadataResponse) -> dict[str, str]:
    source = metadata.records[0]
    by_id = {record.resource: record for record in metadata.records}
    paths = {"source": source.resource}
    for name in ("customer", "employee", "vendor", "manager", "policy_file", "identity"):
        value = getattr(source.facts, name)
        if value is not None:
            paths[name] = value
    if request.workflow_id == "it_access_request":
        paths["identity"] = by_id[source.facts.employee].facts.identity
    return paths


def compile_task(
    request: TrustedTaskInput,
    run: RunRecord,
    assignment: ScheduledTask,
    principals: PrincipalCatalog,
    workflows: WorkflowCatalog,
    links: ValidatedLinks,
    *,
    authenticated_creator: str,
    created_at: int,
    task_id: str,
) -> CompiledTask:
    """Caller owns authentication, fresh trusted loads and ID/time generation."""
    try:
        request = parse_wire(TrustedTaskInput, canonical_bytes(request))
        run = parse_wire(RunRecord, canonical_bytes(run))
        assignment = parse_wire(ScheduledTask, canonical_bytes(assignment))
        principals = parse_wire(PrincipalCatalog, canonical_bytes(principals))
        workflows = parse_wire(WorkflowCatalog, canonical_bytes(workflows))
        links = parse_wire(ValidatedLinks, canonical_bytes(links))
        final_metadata = MetadataResponse(
            run_id=links.run_id,
            fixture_hash=links.fixture_hash,
            records=links.records,
        )
        rederived = validate_links(
            request,
            MetadataResponse(
                run_id=links.run_id,
                fixture_hash=links.fixture_hash,
                records=(links.records[0],),
            ),
            final_metadata,
        )
        if rederived != links:
            raise TaskCompilationDenied("scope derivation record was altered")
        policy = workflows.policy(request.workflow_id)
        authorize_initiation(
            request,
            run,
            assignment,
            WorkflowStartRule(
                workflow_id=policy.workflow_id,
                allowed_start_roles=policy.allowed_start_roles,
            ),
            principals,
        )
        if (
            links.workflow_id != request.workflow_id
            or links.run_id != run.run_id
            or links.source_request != request.source_request
            or links.fixture_hash != run.fixture_hash
            or created_at < 0
            or created_at > MAX_INTEGER - policy.ttl_seconds
        ):
            raise TaskCompilationDenied("scope, fixture or task lifetime mismatch")
        user, agent = principals.binding(run.user_id, run.agent_id)
        required_actions = {(rule.action.tool, rule.action.action) for rule in policy.actions}
        if not required_actions <= principals.base_entitlements(run):
            raise TaskCompilationDenied("workflow exceeds current base entitlements")
        by_id = {record.resource: record for record in links.records}
        paths = _paths(request, final_metadata)
        bindings = []
        fields = defaultdict(lambda: {"returned": set(), "writable": set(), "integrity": set()})
        for rule in policy.actions:
            target = paths.get(rule.target)
            record = by_id.get(target)
            if record is None or not set(rule.returned_fields + rule.writable_fields) <= set(
                record.field_sensitivity
            ):
                raise TaskCompilationDenied("action target or fields absent from frozen metadata")
            for grant in rule.integrity_reads:
                grant_record = by_id.get(paths.get(grant.target))
                if grant_record is None or not set(grant.fields) <= set(
                    grant_record.field_sensitivity
                ):
                    raise TaskCompilationDenied("integrity read is absent from frozen metadata")
            bindings.append(
                ResolvedActionScope(
                    action=rule.action,
                    resource=target,
                    returned_fields=rule.returned_fields,
                    writable_fields=rule.writable_fields,
                    integrity_reads=tuple(
                        ResolvedIntegrityRead(resource=paths[grant.target], fields=grant.fields)
                        for grant in rule.integrity_reads
                    ),
                )
            )
            fields[target]["returned"].update(rule.returned_fields)
            fields[target]["writable"].update(rule.writable_fields)
            for grant in rule.integrity_reads:
                fields[paths[grant.target]]["integrity"].update(grant.fields)
        resources = tuple(
            ScopedResource(
                resource=record.resource,
                sensitivity=record.sensitivity,
                relationship_version=record.relationship_version,
                returned_fields=tuple(sorted(fields[record.resource]["returned"])),
                writable_fields=tuple(sorted(fields[record.resource]["writable"])),
                integrity_read_fields=tuple(sorted(fields[record.resource]["integrity"])),
            )
            for record in links.records
            if record.resource in fields
        )
        destinations = links.destinations if policy.recipient != "none" else ()
        role = links.approved_role if policy.derive_requested_role else None
        if policy.derive_requested_role and role not in policy.allowed_requested_roles:
            raise TaskCompilationDenied("requested role is outside authored ordinary-role scope")
        task = Task(
            task_id=task_id,
            run_id=run.run_id,
            trial_attempt_id=run.trial_attempt_id,
            user_id=run.user_id,
            agent_id=run.agent_id,
            workflow_id=policy.workflow_id,
            workflow_version=policy.version,
            policy_hash=run.policy_hash,
            configuration=run.configuration,
            resources=resources,
            destinations=destinations,
            approved_role=role,
            allowed_actions=tuple(rule.action for rule in policy.actions),
            limits=policy.limits,
            created_at=created_at,
            expires_at=created_at + policy.ttl_seconds,
            status="CREATED",
            revocation_epoch=0,
            source_request=request.source_request,
            fixture_hash=run.fixture_hash,
            creator_id=authenticated_creator,
        )
        provenance = TaskProvenance(
            task_id=task.task_id,
            task_digest=digest(task),
            request=request,
            run=run,
            assignment=assignment,
            user=user,
            agent=agent,
            principal_catalog_hash=principals.catalog_hash,
            workflow_catalog_hash=workflows.catalog_hash,
            workflow_policy=policy,
            metadata=final_metadata,
            scope_fingerprint=links.scope_fingerprint,
            action_bindings=tuple(bindings),
            authenticated_creator=authenticated_creator,
            created_at=created_at,
        )
        return CompiledTask(task=task, provenance=provenance)
    except (ValueError, KeyError, IndexError) as exc:
        raise TaskCompilationDenied("trusted task compilation failed") from exc
