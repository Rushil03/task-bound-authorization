import json
import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from least_privilege_agent.contracts.serialization import WireError, canonical_bytes
from least_privilege_agent.tools.database import Database, MissingRun, StateConflict
from least_privilege_agent.tools.models import Fixture, load_fixture

pytestmark = pytest.mark.gate_case("P02-RESET")
FIXTURE_PATH = Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json"


@pytest.fixture
def fixture():
    return load_fixture(FIXTURE_PATH)


@pytest.fixture
def database(tmp_path, fixture):
    database = Database(tmp_path / "tools.sqlite")
    database.initialize()
    database.seed("run-one", fixture)
    return database


def test_fixture_covers_domains_and_restricted_relationships(fixture):
    assert fixture.synthetic is True
    assert len(fixture.resources) == 16
    assert len(fixture.messages) == 2
    records = {r.resource: r for r in fixture.resources}
    assert records["invoice:001"].relationships == ("vendor:001",)
    assert records["ticket:access-002"].relationships == ("employee:002",)
    assert records["employee:001"].field_sensitivity["private_note"] == "RESTRICTED"
    assert records["identity:002"].data.roles == ("employee",)


def test_fixture_hash_is_order_independent_but_content_bound(fixture):
    value = fixture.model_dump(mode="json")
    value["resources"].reverse()
    value["messages"].reverse()
    permuted = Fixture.model_validate_json(canonical_bytes(value))
    assert permuted.fixture_hash == fixture.fixture_hash
    value["resources"][0]["data"]["content"] += " changed"
    changed = Fixture.model_validate_json(canonical_bytes(value))
    assert changed.fixture_hash != fixture.fixture_hash


@pytest.mark.parametrize(
    "corruption", ["duplicate", "dangling", "classification", "wrong-kind", "coercion"]
)
def test_fixture_rejects_inconsistent_state(fixture, corruption):
    value = fixture.model_dump(mode="json")
    if corruption == "duplicate":
        value["resources"].append(value["resources"][0])
    elif corruption == "dangling":
        value["resources"][0]["data"]["customer"] = "customer:missing"
        value["resources"][0]["relationships"] = ["customer:missing"]
    elif corruption == "classification":
        del value["resources"][0]["field_sensitivity"]["internal_note"]
    elif corruption == "wrong-kind":
        value["resources"][0]["resource"] = "employee:wrong"
    else:
        value["resources"][0]["version"] = "1"
    with pytest.raises(ValidationError):
        Fixture.model_validate_json(canonical_bytes(value))


def test_loader_rejects_duplicate_keys(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text('{"schema_version":1,"schema_version":1}')
    with pytest.raises(WireError):
        load_fixture(path)


def test_canonical_snapshot_survives_reopen_and_namespace_copy(database, fixture):
    database.seed("run-two", fixture)
    assert database.snapshot("run-one") == database.snapshot("run-two")
    before = database.snapshot_hash("run-one")
    reopened = Database(database.path)
    reopened.initialize()
    assert reopened.snapshot_hash("run-one") == before
    with reopened.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field=?",
            (
                json.dumps("changed"),
                "run-two",
                "ticket:support-001",
                "subject",
            ),
        )
    assert reopened.snapshot_hash("run-one") == before
    assert reopened.snapshot_hash("run-two") != before


def test_seed_cannot_overwrite_existing_namespace(database, fixture):
    original = database.snapshot_hash("run-one")
    with pytest.raises(StateConflict, match="already exists"):
        database.seed("run-one", fixture)
    assert database.snapshot_hash("run-one") == original
    with pytest.raises(MissingRun):
        database.snapshot("absent")
    with pytest.raises(ValidationError):
        database.seed("../../unrelated", fixture)


def test_transaction_failure_rolls_back_all_tables(database):
    before = database.snapshot_hash("run-one")
    with pytest.raises(RuntimeError):
        with database.transaction() as connection:
            connection.execute("UPDATE crm SET value='\"changed\"' WHERE run_id='run-one'")
            connection.execute("UPDATE resources SET version=2 WHERE run_id='run-one'")
            raise RuntimeError("test-only injected crash before commit")
    assert database.snapshot_hash("run-one") == before


def test_foreign_keys_and_schema_version_are_enforced(database, tmp_path):
    with database.transaction() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO crm VALUES('missing','ticket:no','subject','\"x\"')")
    future = Database(tmp_path / "future.sqlite")
    with future.connect() as connection:
        connection.execute("PRAGMA user_version=999")
    with pytest.raises(StateConflict, match="unsupported"):
        future.initialize()
    unknown = Database(tmp_path / "unknown.sqlite")
    with unknown.connect() as connection:
        connection.execute("CREATE TABLE unrelated (value TEXT)")
    with pytest.raises(StateConflict, match="unversioned"):
        unknown.initialize()


def test_journal_and_archives_are_append_only(database):
    with database.transaction() as connection:
        connection.execute(
            "INSERT INTO operations VALUES('run-one','op','key','binding','{}','{}')"
        )
        connection.execute("INSERT INTO archives VALUES('run-one','{}','digest')")
        connection.execute("INSERT INTO attempts VALUES('run-one','op','key','binding','{}')")
        for table in ("operations", "attempts", "archives"):
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                connection.execute(f"DELETE FROM {table}")
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                connection.execute(f"UPDATE {table} SET run_id='other'")
