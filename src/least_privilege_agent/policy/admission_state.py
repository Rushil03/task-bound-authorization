"""Current task/action facts held under the gateway's two local SQLite locks."""

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass

from least_privilege_agent.contracts.base import Epoch, Identifier
from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.credentials import (
    AgentCredentials,
    InvalidAgentCredential,
    TaskClaims,
)
from least_privilege_agent.identity.lifecycle import RunLifecycle, TaskLifecycle
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.versions import CurrentScope, current_scope
from least_privilege_agent.policy.projection import ActionProjection, project_task_action
from least_privilege_agent.tools.database import Database


class TaskUnavailable(ValueError):
    """The task cannot provide current business-action authority."""


@dataclass(frozen=True)
class LockedTaskAction:
    control_connection: sqlite3.Connection
    bundle: CompiledTask
    run: RunLifecycle
    task: TaskLifecycle
    observed_at: Epoch
    metadata: MetadataResponse
    scope: CurrentScope
    projection: ActionProjection
    claims: TaskClaims | None


@contextmanager
def locked_task_action(
    control: ControlStore,
    business: Database,
    task_id: Identifier,
    action,
    *,
    clock: Callable[[], Epoch] | None = None,
    credentials: AgentCredentials | None = None,
    token: str | None = None,
) -> Iterator[LockedTaskAction]:
    """Hold control then business write locks while checking current action scope.

    A future admission must validate the credential and write its durable
    decision under these same locks. No network or tool dispatch belongs here.
    Returning this snapshot alone does not admit an operation.
    """
    if control.path.resolve() == business.path.resolve():
        raise ValueError("control and business stores must be separate files")
    if (credentials is None) != (token is None):
        raise ValueError("credential and token must be supplied together")
    if credentials is not None:
        if clock is not None or credentials.store.path.resolve() != control.path.resolve():
            raise ValueError("credential authority must use the locked control store and clock")
        clock = credentials.clock
        if credentials.authenticate_task(token).task_id != task_id:
            raise InvalidAgentCredential("credential is for a different task")
    if clock is None:
        raise ValueError("trusted clock is required")
    with (
        closing(control.connect()) as control_connection,
        business.connect() as business_connection,
    ):
        control_connection.execute("BEGIN IMMEDIATE")
        try:
            business_connection.execute("BEGIN IMMEDIATE")
            now = clock()
            bundle, run, task = control.current_task_in(control_connection, task_id, now=now)
            if (
                bundle.task.configuration != "TASK_BOUND"
                or task.status != "ACTIVE"
                or not run.active
                or run.run_epoch != bundle.provenance.run.run_epoch
                or now < bundle.task.created_at
                or now >= bundle.task.expires_at
            ):
                raise TaskUnavailable("task is not active for an action")
            request = MetadataRequest(
                resources=tuple(record.resource for record in bundle.provenance.metadata.records)
            )
            metadata = business.metadata_in(business_connection, bundle.task.run_id, request)
            scope = current_scope(bundle, metadata)
            projection = project_task_action(bundle, metadata, action)
            claims = (
                credentials.validate_task_in(token, control_connection, bundle.task.task_id)
                if credentials is not None
                else None
            )
            yield LockedTaskAction(
                control_connection=control_connection,
                bundle=bundle,
                run=run,
                task=task,
                observed_at=now,
                metadata=metadata,
                scope=scope,
                projection=projection,
                claims=claims,
            )
            final_now = clock()
            if not now <= final_now < bundle.task.expires_at:
                raise TaskUnavailable("task authority ended while holding the locks")
            if credentials is not None:
                credentials.validate_task_in(token, control_connection, bundle.task.task_id)
            # A later decision write in the control store must be durable
            # before another business writer can advance these versions.
            control_connection.execute("COMMIT")
        except BaseException:
            if control_connection.in_transaction:
                control_connection.execute("ROLLBACK")
            raise
        finally:
            if business_connection.in_transaction:
                business_connection.execute("ROLLBACK")
