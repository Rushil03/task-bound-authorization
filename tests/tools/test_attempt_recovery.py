"""Durable uncertainty across actual SQLite crash boundaries and coordinated races."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event

import pytest

from least_privilege_agent.tools.actions import ActionExecutor
from least_privilege_agent.tools.admin import Administration, ResetRequest, StopRequest
from least_privilege_agent.tools.database import Database, StateConflict
from least_privilege_agent.tools.engine import Engine, OutcomeUnknown

pytestmark = pytest.mark.gate_case("P02-RECEIPTS")


@pytest.mark.parametrize("boundary", ["reservation", "read", "mutation", "receipt"])
def test_unresolved_attempt_survives_restart_without_reexecution_or_false_seal(
    boundary, engine, db, clock, intent, monkeypatch
):
    request = intent("read_employee", parameters={"fields": ["private_note"]})
    if boundary == "mutation":
        request = intent("write_file")
    before = db.snapshot_hash("run-one")
    called = []
    method = {
        "reservation": (engine, "_reserve"),
        "read": (ActionExecutor, "read"),
        "mutation": (ActionExecutor, "execute"),
        "receipt": (engine, "_persist"),
    }[boundary]
    original = getattr(*method)

    def crash_after(*args, **kwargs):
        result = original(*args, **kwargs)
        called.append(result)
        raise RuntimeError("test-only fault after " + boundary)

    with monkeypatch.context() as patch:
        patch.setattr(*method, crash_after)
        with pytest.raises(RuntimeError):
            engine.execute(request)
    assert called
    assert db.snapshot_hash("run-one") == before
    reopened = Engine(Database(db.path), cursor_key=b"c" * 32, clock=clock)
    assert reopened.receipt("run-one", request.proposal.operation_id) is None
    for retry in (reopened.execute, reopened.seal):
        with pytest.raises(OutcomeUnknown):
            retry(request)
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_crash_before_reservation_commit_allows_truthful_no_effect_seal(
    engine, db, intent, monkeypatch
):
    original = db.transaction

    @contextmanager
    def abort_transaction():
        with original() as connection:
            yield connection
            raise RuntimeError("test-only abort before reservation commit")

    request = intent("read_employee")
    with monkeypatch.context() as patch:
        patch.setattr(db, "transaction", abort_transaction)
        with pytest.raises(RuntimeError):
            engine.execute(request)
    receipt = engine.seal(request)
    assert receipt.outcome == "FAILED_NO_EFFECT" and not receipt.effects
    assert engine.execute(request) == receipt
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 0


def test_reservation_wins_race_without_duplicate_execution_or_false_seal(
    engine, db, intent, post, monkeypatch
):
    request = intent("reset_password")
    reserved, release = Event(), Event()
    original = engine._reserve

    def pause_after_reservation(value):
        result = original(value)
        reserved.set()
        assert release.wait(timeout=5)
        return result

    monkeypatch.setattr(engine, "_reserve", pause_after_reservation)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(engine.execute, request)
        try:
            assert reserved.wait(timeout=5)
            for path in ("/v1/operations", f"/v1/operations/{request.proposal.operation_id}/seal"):
                result = post(path, request)
                assert result.status_code == 503
                assert result.json()["status"] == "outcome_unknown"
            assert db.versions("run-one")["identity:001"] == 1
        finally:
            release.set()
        receipt = first.result(timeout=10)
    assert engine.execute(request) == engine.seal(request) == receipt
    assert db.versions("run-one")["identity:001"] == 2


@pytest.mark.parametrize("conflict", ["operation", "key", "binding"])
def test_unresolved_attempt_keeps_identity_binding(conflict, engine, intent):
    first = intent("write_file", operation_id="one", key="key")
    engine._reserve(first)
    second = intent(
        "write_file",
        operation_id="two" if conflict == "operation" else "one",
        key="other" if conflict == "key" else "key",
        parameters={"content": "changed"} if conflict == "binding" else None,
    )
    for method in (engine.execute, engine.seal):
        with pytest.raises(StateConflict):
            method(second)
        with pytest.raises(OutcomeUnknown):
            method(first)


def test_stop_between_reservation_and_execution_prevents_access(
    engine, db, clock, intent, business_fixture, monkeypatch
):
    admin = Administration(db, clock=clock)
    original = engine._reserve

    def stop_after_reservation(value):
        result = original(value)
        admin.stop("run-one", StopRequest(fixture_hash=business_fixture.fixture_hash))
        return result

    monkeypatch.setattr(engine, "_reserve", stop_after_reservation)
    receipt = engine.execute(intent("read_employee"))
    assert receipt.reason == "run_not_active"
    assert receipt.outcome == "FAILED_NO_EFFECT" and not receipt.effects


def test_reset_cannot_omit_unresolved_attempt(engine, db, clock, intent, business_fixture):
    request = intent("read_employee")
    engine._reserve(request)
    admin = Administration(db, clock=clock)
    admin.stop("run-one", StopRequest(fixture_hash=business_fixture.fixture_hash))
    proof = ResetRequest(
        fixture_hash=business_fixture.fixture_hash,
        new_run_id="run-two",
        admissions_stopped=True,
        operations=(),
    )
    before = db.snapshot_hash("run-one")
    with pytest.raises(StateConflict, match="unresolved"):
        admin.reset("run-one", proof, actor="test-controller")
    assert db.snapshot_hash("run-one") == before
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM archives").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 1


def test_lost_response_after_commit_replays_despite_retained_attempt(engine, intent, db):
    request = intent("write_file")
    receipt = engine.execute(request)
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 1
    assert engine.execute(request) == engine.seal(request) == receipt
    assert db.versions("run-one")["file:001"] == 2
