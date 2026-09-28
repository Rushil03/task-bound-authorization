"""Search projection must bind every live member and every requested field."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.collection import COLLECTION_KIND
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.policy.collection_projection import project_baseline_collection
from least_privilege_agent.policy.projection import ProjectionDenied
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.models import DEFAULT_FIELDS, load_fixture

pytestmark = pytest.mark.gate_case("P04-COLLECTION-PROJECTION")

CASES = (
    ("tickets", "crm", "search_tickets"),
    ("customers", "crm", "search_customers"),
    ("employees", "hr", "search_employees"),
    ("files", "files", "list_files"),
)


@pytest.fixture
def database(tmp_path):
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db


def view(db, collection):
    with db.transaction() as connection:
        snapshot = db.collection_members_in(connection, "run-1", collection)
        batches = []
        ids = [member.resource for member in snapshot.members]
        for start in range(0, len(ids), 16):
            batches.append(
                db.metadata_in(
                    connection, "run-1", MetadataRequest(resources=tuple(ids[start : start + 16]))
                )
            )
    return snapshot, tuple(batches)


def action(collection, tool, name, *, fields=(), cursor=None):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": tool,
                "action": name,
                "resource": f"collection:{collection}",
                "parameters": {
                    "query": "needle",
                    "fields": list(fields),
                    "limit": 2,
                    "cursor": cursor,
                },
            }
        ),
    )


@pytest.mark.parametrize("collection,tool,name", CASES)
def test_projects_every_live_member_with_classified_fields(database, collection, tool, name):
    snapshot, batches = view(database, collection)
    projected = project_baseline_collection(snapshot, batches, action(collection, tool, name))
    assert projected.target == f"collection:{collection}"
    assert projected.selections[0].resource == projected.target
    assert not projected.selections[0].read_fields and not projected.selections[0].write_fields
    assert tuple(item.resource for item in projected.selections[1:]) == tuple(
        member.resource for member in snapshot.members
    )
    for selected in projected.selections[1:]:
        assert selected.read_fields == tuple(sorted(DEFAULT_FIELDS[COLLECTION_KIND[collection]]))
        assert not selected.write_fields
    assert len(projected.affected_sensitivities) >= len(snapshot.members)


def test_rejects_missing_duplicate_extra_and_stale_member_metadata(database):
    snapshot, batches = view(database, "tickets")
    act = action("tickets", "crm", "search_tickets", fields=("subject",))
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, (), act)
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, (*batches, batches[0]), act)
    stale = batches[0].model_copy(
        update={
            "records": tuple(
                r.model_copy(update={"version": r.version + 1}) for r in batches[0].records
            )
        }
    )
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, (stale,), act)
    other = database.metadata("run-1", MetadataRequest(resources=("customer:001",)))
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, (*batches, other), act)


def test_rejects_run_fixture_and_missing_field_classification(database):
    snapshot, batches = view(database, "tickets")
    act = action("tickets", "crm", "search_tickets", fields=("subject",))
    for changed in (
        batches[0].model_copy(update={"run_id": "another-run"}),
        batches[0].model_copy(update={"fixture_hash": "0" * 64}),
    ):
        with pytest.raises(ProjectionDenied):
            project_baseline_collection(snapshot, (changed,), act)
    records = list(batches[0].records)
    records[0] = records[0].model_copy(
        update={
            "field_sensitivity": {
                k: v for k, v in records[0].field_sensitivity.items() if k != "subject"
            }
        }
    )
    unclassified = batches[0].model_copy(update={"records": tuple(records)})
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, (unclassified,), act)


def test_rejects_wrong_collection_action_and_nonsearch(database):
    snapshot, batches = view(database, "tickets")
    for act in (
        action("customers", "crm", "search_customers"),
        parse_wire(
            ACTION_ADAPTER,
            canonical_bytes(
                {
                    "tool": "crm",
                    "action": "read_ticket",
                    "resource": "ticket:support-001",
                    "parameters": {"fields": ["subject"]},
                }
            ),
        ),
    ):
        with pytest.raises(ProjectionDenied):
            project_baseline_collection(snapshot, batches, act)


def test_seventeen_member_projection_requires_complete_multiple_batches(database):
    original, _ = view(database, "tickets")
    source = original.members[0].resource
    with database.transaction() as connection:
        for index in range(17 - len(original.members)):
            new_id = f"ticket:synthetic-{index:03}"
            connection.execute(
                "INSERT INTO resources SELECT run_id,?,kind,version,metadata,deleted "
                "FROM resources WHERE run_id=? AND resource=?",
                (new_id, "run-1", source),
            )
            connection.execute(
                "INSERT INTO crm SELECT run_id,?,field,value FROM crm "
                "WHERE run_id=? AND resource=?",
                (new_id, "run-1", source),
            )
    snapshot, batches = view(database, "tickets")
    assert len(snapshot.members) == 17 and len(batches) == 2
    act = action("tickets", "crm", "search_tickets", fields=("subject",))
    assert len(project_baseline_collection(snapshot, batches, act).selections) == 18
    with pytest.raises(ProjectionDenied):
        project_baseline_collection(snapshot, batches[:1], act)
