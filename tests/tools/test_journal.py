from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from least_privilege_agent.tools.actions import ActionExecutor
from least_privilege_agent.tools.database import StateConflict
from least_privilege_agent.tools.engine import Engine, OutcomeUnknown


@pytest.mark.gate_case("P02-IDEMPOTENCY")
def test_replay_survives_changed_version_deadline_and_process_reopen(engine, db, clock, intent):
    request = intent("write_file")
    receipt = engine.execute(request)
    assert db.versions("run-one")["file:001"] == 2
    clock.now = 999
    restarted = Engine(db, cursor_key=b"test-only-cursor-key-32-bytes-long", clock=clock)
    assert restarted.execute(request) == receipt
    assert db.versions("run-one")["file:001"] == 2


@pytest.mark.gate_case("P02-IDEMPOTENCY")
@pytest.mark.parametrize("conflict", ["digest", "key", "operation"])
def test_id_key_or_binding_conflict_cannot_reexecute(conflict, engine, db, intent):
    first = intent("write_file", operation_id="one", key="unique")
    engine.execute(first)
    if conflict == "operation":
        second = intent("write_file", operation_id="two", key="unique")
    elif conflict == "key":
        second = intent("write_file", operation_id="one", key="different")
    else:
        second = intent(
            "write_file", operation_id="one", key="unique", parameters={"content": "tampered"}
        )
    before = db.snapshot_hash("run-one")
    with pytest.raises(StateConflict):
        engine.execute(second)
    assert db.snapshot_hash("run-one") == before


@pytest.mark.gate_case("P02-IDEMPOTENCY")
def test_concurrent_duplicates_from_independent_connections_commit_once(engine, db, clock, intent):
    request = intent("reset_password")
    barrier = Barrier(2)

    def dispatch():
        worker = Engine(db, cursor_key=b"test-only-cursor-key-32-bytes-long", clock=clock)
        barrier.wait(timeout=5)
        try:
            return worker.execute(request)
        except OutcomeUnknown:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = [pool.submit(dispatch) for _ in range(2)]
        receipts = [left.result(timeout=10), right.result(timeout=10)]
    terminal = engine.execute(request)
    assert all(r is None or r == terminal for r in receipts)
    assert any(r == terminal for r in receipts)
    identity = next(
        r for r in db.snapshot("run-one")["resources"] if r["resource"] == "identity:001"
    )
    assert identity["data"]["password_generation"] == 1
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


@pytest.mark.gate_case("P02-RECEIPTS")
def test_crash_between_business_write_and_receipt_rolls_back_both(engine, db, intent, monkeypatch):
    request = intent("write_file")
    before = db.snapshot_hash("run-one")

    def fail_persist(*args):
        raise RuntimeError("test-only crash before receipt insertion")

    with monkeypatch.context() as patch:
        patch.setattr(engine, "_persist", fail_persist)
        with pytest.raises(RuntimeError):
            engine.execute(request)
    assert db.snapshot_hash("run-one") == before
    assert engine.receipt("run-one", request.proposal.operation_id) is None
    with pytest.raises(OutcomeUnknown):
        engine.execute(request)
    with pytest.raises(OutcomeUnknown):
        engine.seal(request)
    assert db.versions("run-one")["file:001"] == 1


@pytest.mark.gate_case("P02-RECEIPTS")
def test_crash_after_receipt_insert_still_rolls_back_everything(engine, db, intent, monkeypatch):
    request = intent("send_internal")
    before = db.snapshot_hash("run-one")
    original = engine._persist

    def insert_then_crash(*args):
        original(*args)
        raise RuntimeError("test-only crash after receipt insert before commit")

    with monkeypatch.context() as patch:
        patch.setattr(engine, "_persist", insert_then_crash)
        with pytest.raises(RuntimeError):
            engine.execute(request)
    assert db.snapshot_hash("run-one") == before
    assert engine.receipt("run-one", request.proposal.operation_id) is None
    with pytest.raises(OutcomeUnknown):
        engine.execute(request)
    with pytest.raises(OutcomeUnknown):
        engine.seal(request)
    assert len(db.snapshot("run-one")["messages"]) == 2


@pytest.mark.gate_case("P02-SEAL-RACE")
def test_missing_is_unknown_then_seal_prevents_delayed_dispatch(engine, db, intent):
    request = intent("write_file")
    before = db.snapshot_hash("run-one")
    assert engine.receipt("run-one", request.proposal.operation_id) is None
    receipt = engine.seal(request)
    assert receipt.reason == "sealed_before_execution"
    assert receipt.outcome == "FAILED_NO_EFFECT"
    assert engine.execute(request) == receipt
    assert engine.seal(request) == receipt
    assert db.snapshot_hash("run-one") == before


@pytest.mark.gate_case("P02-SEAL-RACE")
def test_seal_after_commit_preserves_committed_receipt(engine, intent):
    request = intent("write_file")
    receipt = engine.execute(request)
    assert engine.seal(request) == receipt
    assert receipt.outcome == "COMMITTED"


@pytest.mark.gate_case("P02-SEAL-RACE")
def test_concurrent_seal_and_dispatch_have_one_terminal_winner(engine, db, intent):
    request = intent("write_file")
    before = db.snapshot_hash("run-one")
    barrier = Barrier(2)

    def compete(method):
        barrier.wait(timeout=5)
        try:
            return method(request)
        except OutcomeUnknown:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        dispatch = pool.submit(compete, engine.execute)
        seal = pool.submit(compete, engine.seal)
        receipt = dispatch.result(timeout=10)
        sealed = seal.result(timeout=10)
        assert sealed is None or receipt == sealed
    assert engine.execute(request) == receipt
    assert (db.snapshot_hash("run-one") == before) == (receipt.outcome == "FAILED_NO_EFFECT")
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


@pytest.mark.gate_case("P02-DEADLINE")
@pytest.mark.parametrize(
    "now,expected",
    [
        (99, "admission_in_future"),
        (119, "executed"),
        (120, "deadline_expired"),
        (121, "deadline_expired"),
    ],
)
def test_deadline_boundary_is_closed_at_expiry(now, expected, engine, clock, intent):
    request = intent("write_file")
    clock.now = now
    receipt = engine.execute(request)
    assert receipt.reason == expected
    assert receipt.outcome == ("COMMITTED" if expected == "executed" else "FAILED_NO_EFFECT")


@pytest.mark.gate_case("P02-DEADLINE")
def test_expiry_during_execution_rolls_back_state(engine, db, clock, intent, monkeypatch):
    request = intent("write_file")
    before = db.snapshot_hash("run-one")
    execute = ActionExecutor.execute

    def expire_after_write(self):
        result = execute(self)
        clock.now = 120
        return result

    monkeypatch.setattr(ActionExecutor, "execute", expire_after_write)
    receipt = engine.execute(request)
    assert receipt.reason == "deadline_expired"
    assert receipt.effects == ()
    assert db.snapshot_hash("run-one") == before


@pytest.mark.gate_case("P02-IDEMPOTENCY")
def test_retry_keys_are_scoped_to_principal_but_operation_ids_are_global(engine, intent):
    first = intent("read_file", operation_id="one", key="shared-client-key")
    assert engine.execute(first).outcome == "COMMITTED"
    second = intent("read_file", operation_id="two", key="shared-client-key")
    authority = second.proposal.authority.model_copy(update={"user_id": "other-user"})
    second = second.model_copy(
        update={"proposal": second.proposal.model_copy(update={"authority": authority})}
    )
    assert engine.execute(second).outcome == "COMMITTED"
    collision = second.model_copy(
        update={"proposal": second.proposal.model_copy(update={"operation_id": "one"})}
    )
    with pytest.raises(StateConflict):
        engine.execute(collision)


@pytest.mark.gate_case("P02-RECEIPTS")
def test_message_operation_id_cannot_collide_with_seeded_history(engine, db, intent):
    receipt = engine.execute(intent("send_internal", operation_id="seed-001"))
    assert receipt.outcome == "COMMITTED"
    assert receipt.result["message_id"] != "seed-001"
    assert len(db.snapshot("run-one")["messages"]) == 3


@pytest.mark.gate_case("P02-RECEIPTS")
def test_secondary_relationship_change_invalidates_bound_operation(engine, db, intent):
    import json

    request = intent("grant_role")
    with db.transaction() as connection:
        row = connection.execute(
            "SELECT metadata FROM resources WHERE run_id=? AND resource=?",
            ("run-one", "ticket:access-002"),
        ).fetchone()
        metadata = json.loads(row[0])
        metadata["relationships"] = ["employee:001"]
        metadata["relationship_version"] += 1
        connection.execute(
            "UPDATE resources SET version=version+1,metadata=? WHERE run_id=? AND resource=?",
            (json.dumps(metadata), "run-one", "ticket:access-002"),
        )
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='employee'",
            (json.dumps("employee:001"), "run-one", "ticket:access-002"),
        )
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.reason == "version_mismatch"
    assert receipt.effects == () and receipt.result is None
    assert db.snapshot_hash("run-one") == before
