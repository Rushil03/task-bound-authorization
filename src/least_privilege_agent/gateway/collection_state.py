"""Read one complete classified collection under the caller's business transaction."""

from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.policy.collection_projection import project_baseline_collection
from least_privilege_agent.tools.actions import SEARCHES
from least_privilege_agent.tools.database import Database


def collection_state_in(business: Database, connection, run_id: str, action):
    if action.action not in SEARCHES:
        raise ValueError("action is not a collection search")
    snapshot = business.collection_members_in(
        connection, run_id, action.resource.removeprefix("collection:")
    )
    resources = [member.resource for member in snapshot.members]
    batches = tuple(
        business.metadata_in(
            connection, run_id, MetadataRequest(resources=tuple(resources[start : start + 16]))
        )
        for start in range(0, len(resources), 16)
    )
    projection = project_baseline_collection(snapshot, batches, action)
    return snapshot, projection
