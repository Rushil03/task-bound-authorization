"""Bind a task search's collection marker without widening business-record scope."""

from least_privilege_agent.contracts.protocol import ResourceVersion
from least_privilege_agent.identity.workflows import TASK_SEARCHES
from least_privilege_agent.policy.projection import ProjectionDenied


def task_projection_versions(business, connection, bundle, scope, projection):
    selected = {item.resource for item in projection.selections}
    markers = {resource for resource in selected if resource.startswith("collection:")}
    versions = tuple(item for item in scope.versions if item.resource in selected)
    if not markers:
        if {item.resource for item in versions} != selected:
            raise ProjectionDenied("selected task resource lacks a current version")
        return versions
    search = TASK_SEARCHES.get((projection.action.tool, projection.action.action))
    if search is None or markers != {search[1]} or projection.target != search[1]:
        raise ProjectionDenied("unexpected task collection marker")
    marker = next(item for item in projection.selections if item.resource == search[1])
    if marker.read_fields or marker.write_fields:
        raise ProjectionDenied("task collection marker cannot grant fields")
    snapshot = business.collection_members_in(
        connection, bundle.task.run_id, search[1].removeprefix("collection:")
    )
    members = {item.resource: item.version for item in snapshot.members}
    if (
        snapshot.run_id != bundle.task.run_id
        or snapshot.fixture_hash != bundle.task.fixture_hash
        or {item.resource for item in versions} != selected - markers
        or any(members.get(item.resource) != item.version for item in versions)
    ):
        raise ProjectionDenied("task search membership differs from current frozen scope")
    return (ResourceVersion(resource=search[1], version=snapshot.version), *versions)
