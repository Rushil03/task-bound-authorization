"""Complete trusted collection membership is bounded and never silently truncated."""

from pathlib import Path

import pytest

from least_privilege_agent.contracts.collection import COLLECTION_KIND, MAX_COLLECTION_MEMBERS
from least_privilege_agent.tools.database import Database, StateConflict
from least_privilege_agent.tools.models import load_fixture

pytestmark = pytest.mark.gate_case("P04-COLLECTION-SNAPSHOT")


@pytest.fixture
def database(tmp_path):
    fixture = load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-1", fixture)
    return db, fixture


@pytest.mark.parametrize("collection", tuple(COLLECTION_KIND))
def test_complete_member_set_matches_current_business_rows(database, collection):
    db, fixture = database
    snapshot = db.collection_members("run-1", collection)
    assert snapshot.run_id == "run-1" and snapshot.fixture_hash == fixture.fixture_hash
    assert snapshot.version == 1
    assert tuple(member.resource for member in snapshot.members) == tuple(
        sorted(
            record.resource
            for record in fixture.resources
            if record.data.kind == COLLECTION_KIND[collection]
        )
    )
    with db.transaction() as connection:
        assert db.collection_members_in(connection, "run-1", collection) == snapshot


def test_member_and_marker_versions_are_read_in_one_transaction(database):
    db, _ = database
    before = db.collection_members("run-1", "tickets")
    target = before.members[0].resource
    with db.transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", target),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
        after = db.collection_members_in(connection, "run-1", "tickets")
        assert after.version == before.version + 1
        assert next(m.version for m in after.members if m.resource == target) == 2
    assert db.collection_members("run-1", "tickets") == after


def test_exact_member_limit_succeeds_and_next_member_rejects(database):
    db, _ = database
    existing = len(db.collection_members("run-1", "tickets").members)
    with db.transaction() as connection:
        for index in range(MAX_COLLECTION_MEMBERS - existing):
            connection.execute(
                "INSERT INTO resources VALUES(?,?,'ticket',1,'{}',0)",
                ("run-1", f"ticket:overflow-{index:03}"),
            )
    assert len(db.collection_members("run-1", "tickets").members) == MAX_COLLECTION_MEMBERS
    with db.transaction() as connection:
        connection.execute(
            "INSERT INTO resources VALUES(?,?,'ticket',1,'{}',0)",
            ("run-1", "ticket:overflow-last"),
        )
    with pytest.raises(StateConflict, match="complete-snapshot limit"):
        db.collection_members("run-1", "tickets")


def test_deleted_rows_are_excluded_and_run_and_marker_must_be_active(database):
    db, _ = database
    before = db.collection_members("run-1", "tickets")
    with db.transaction() as connection:
        connection.execute(
            "UPDATE resources SET deleted=1 WHERE run_id=? AND resource=?",
            ("run-1", before.members[0].resource),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
    after = db.collection_members("run-1", "tickets")
    assert len(after.members) == len(before.members) - 1
    with db.transaction() as connection:
        connection.execute(
            "UPDATE resources SET deleted=1 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
    with pytest.raises(StateConflict, match="marker"):
        db.collection_members("run-1", "tickets")
    with db.transaction() as connection:
        connection.execute(
            "UPDATE resources SET deleted=0 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
        connection.execute("UPDATE runs SET status='STOPPED' WHERE run_id=?", ("run-1",))
    with pytest.raises(StateConflict, match="run is not active"):
        db.collection_members("run-1", "tickets")


def test_transaction_and_collection_name_are_required(database):
    db, _ = database
    with db.connect() as connection, pytest.raises(StateConflict, match="transaction"):
        db.collection_members_in(connection, "run-1", "tickets")
    with pytest.raises(StateConflict, match="unsupported"):
        db.collection_members("run-1", "vendors")


def test_contract_rejects_duplicates_wrong_kind_and_unordered_members(database):
    from pydantic import ValidationError

    from least_privilege_agent.contracts.collection import CollectionSnapshot
    from least_privilege_agent.contracts.protocol import ResourceVersion

    db, _ = database
    original = db.collection_members("run-1", "tickets")
    first = original.members[0]
    for members in (
        (first, first),
        (ResourceVersion(resource="customer:001", version=1),),
        tuple(reversed(original.members)),
    ):
        if members == original.members:
            continue
        with pytest.raises(ValidationError):
            CollectionSnapshot(
                run_id=original.run_id,
                fixture_hash=original.fixture_hash,
                collection=original.collection,
                version=original.version,
                members=members,
            )
