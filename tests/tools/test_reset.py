from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.tools.actions import ActionExecutor

pytestmark = pytest.mark.gate_case("P02-RESET")


def stop(post, fixture):
    return post(
        "/v1/runs/run-one/stop",
        {"schema_version": 1, "fixture_hash": fixture.fixture_hash},
        audience="lpa-fixture-admin",
    )


def reset_request(fixture, *intents, new_run="run-two"):
    return {
        "schema_version": 1,
        "fixture_hash": fixture.fixture_hash,
        "admissions_stopped": True,
        "new_run_id": new_run,
        "operations": [
            {"operation_id": r.proposal.operation_id, "bound_digest": r.proposal.bound_digest}
            for r in intents
        ],
    }


def test_reset_requires_stopped_admissions_and_terminal_reconciliation(
    post, intent, business_fixture, db
):
    request = intent("write_file")
    proof = reset_request(business_fixture, request)
    original = db.snapshot_hash("run-one")
    assert post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin").status_code == 409
    assert stop(post, business_fixture).status_code == 200
    assert post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin").status_code == 409
    sealed = post(f"/v1/operations/{request.proposal.operation_id}/seal", request)
    assert sealed.json()["outcome"] == "FAILED_NO_EFFECT"
    result = post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin")
    assert result.status_code == 200, result.text
    assert db.snapshot_hash("run-one") == original == db.snapshot_hash("run-two")
    assert post("/v1/operations", request).json() == sealed.json()
    assert post("/v1/operations", intent("write_file")).status_code == 409


def test_reset_preserves_complete_evidence_and_does_not_reopen_on_retry(
    post, client, token, intent, business_fixture, db
):
    original = db.snapshot_hash("run-one")
    request = intent("write_file")
    receipt = post("/v1/operations", request).json()
    mutated = db.snapshot("run-one")
    assert stop(post, business_fixture).status_code == 200
    proof = reset_request(business_fixture, request)
    result = post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin")
    assert result.status_code == 200
    headers = {"authorization": "Bearer " + token("lpa-fixture-admin")}
    archive = client.get("/v1/runs/run-one/archive", headers=headers)
    assert archive.status_code == 200
    assert digest(archive.json()) == result.json()["archive_digest"]
    assert archive.json()["source_run_id"] == "run-one"
    assert archive.json()["business_state"] == mutated
    assert archive.json()["attempts"] == [request.model_dump(mode="json")]
    assert archive.json()["operations"] == [
        {"intent": request.model_dump(mode="json"), "receipt": receipt}
    ]
    assert db.snapshot("run-one") == mutated
    assert db.snapshot_hash("run-two") == original
    assert (
        post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin").json() == result.json()
    )
    changed = {**proof, "new_run_id": "run-three"}
    assert post("/v1/runs/run-one/reset", changed, audience="lpa-fixture-admin").status_code == 409
    assert client.get("/v1/runs/run-one/archive", headers=headers).json() == archive.json()
    assert stop(post, business_fixture).status_code == 409


@pytest.mark.parametrize(
    "change,status",
    [
        ("omit", 409),
        ("wrong-digest", 409),
        ("wrong-fixture", 409),
        ("duplicate", 422),
        ("no-attestation", 422),
        ("numeric-attestation", 422),
        ("path", 422),
        ("database-path", 422),
        ("same-run", 409),
        ("existing-run", 409),
    ],
)
def test_invalid_reset_never_changes_any_namespace(
    change, status, post, intent, business_fixture, db
):
    db.seed("unrelated-run", business_fixture)
    request = intent("write_file")
    assert post("/v1/operations", request).status_code == 200
    assert stop(post, business_fixture).status_code == 200
    before = db.snapshot_hash("run-one")
    unrelated = db.snapshot_hash("unrelated-run")
    proof = reset_request(business_fixture, request)
    if change == "omit":
        proof["operations"] = []
    if change == "wrong-digest":
        proof["operations"][0]["bound_digest"] = "0" * 64
    if change == "wrong-fixture":
        proof["fixture_hash"] = "0" * 64
    if change == "duplicate":
        proof["operations"] *= 2
    if change == "no-attestation":
        proof["admissions_stopped"] = False
    if change == "numeric-attestation":
        proof["admissions_stopped"] = 1
    if change == "path":
        proof["new_run_id"] = "../../unrelated.sqlite"
    if change == "database-path":
        proof["database_path"] = "/unrelated.sqlite"
    if change == "same-run":
        proof["new_run_id"] = "run-one"
    if change == "existing-run":
        proof["new_run_id"] = "unrelated-run"
    assert post("/v1/runs/run-one/reset", proof, audience="lpa-fixture-admin").status_code == status
    assert db.snapshot_hash("run-one") == before
    assert db.snapshot_hash("unrelated-run") == unrelated
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM archives").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 2


def test_admin_routes_refuse_gateway_and_wrong_run_credentials(
    post, client, token, business_fixture, db
):
    proof = reset_request(business_fixture)
    assert post("/v1/runs/run-one/reset", proof).status_code == 401
    assert (
        post("/v1/runs/run-one/stop", {"fixture_hash": business_fixture.fixture_hash}).status_code
        == 401
    )
    assert post("/v1/runs/run-one/seed", business_fixture).status_code == 401
    assert (
        client.get(
            "/v1/runs/run-one/archive", headers={"authorization": "Bearer " + token()}
        ).status_code
        == 401
    )
    assert (
        post(
            "/v1/runs/run-one/stop",
            {"fixture_hash": business_fixture.fixture_hash},
            audience="lpa-fixture-admin",
            run_id="other-run",
        ).status_code
        == 401
    )
    before = db.snapshot_hash("run-one")
    assert (
        post("/v1/runs/run-one/seed", business_fixture, audience="lpa-fixture-admin").status_code
        == 409
    )
    assert db.snapshot_hash("run-one") == before
    seeded = post(
        "/v1/runs/new-run/seed", business_fixture, audience="lpa-fixture-admin", run_id="new-run"
    )
    assert seeded.status_code == 201
    assert db.snapshot_hash("new-run") == before


def test_stop_serializes_with_inflight_transaction_and_prevents_late_effect(
    post, intent, business_fixture, db, monkeypatch
):
    entered, release, stopping = Event(), Event(), Event()
    original = ActionExecutor.execute

    def held_execute(self):
        result = original(self)
        entered.set()
        assert release.wait(timeout=5)
        return result

    monkeypatch.setattr(ActionExecutor, "execute", held_execute)
    request = intent("write_file")

    def stop_after_entry():
        assert entered.wait(timeout=5)
        stopping.set()
        return stop(post, business_fixture)

    with ThreadPoolExecutor(max_workers=2) as pool:
        executing = pool.submit(post, "/v1/operations", request)
        halted = pool.submit(stop_after_entry)
        try:
            assert stopping.wait(timeout=5)
        finally:
            release.set()
        assert executing.result(timeout=10).json()["outcome"] == "COMMITTED"
        assert halted.result(timeout=10).status_code == 200
    version = db.versions("run-one")["file:001"]
    delayed = post("/v1/operations", intent("write_file"))
    assert delayed.json()["reason"] == "run_not_active"
    assert db.versions("run-one")["file:001"] == version


def test_reset_failure_rolls_back_archive_and_new_namespace(
    post, business_fixture, db, monkeypatch
):
    assert stop(post, business_fixture).status_code == 200
    seed = db.seed_in

    def fail_after_clone(*args):
        seed(*args)
        raise RuntimeError("test-only interrupted reset")

    monkeypatch.setattr(db, "seed_in", fail_after_clone)
    result = post(
        "/v1/runs/run-one/reset", reset_request(business_fixture), audience="lpa-fixture-admin"
    )
    assert result.status_code == 503
    assert result.json()["status"] == "outcome_unknown"
    assert "interrupted reset" not in result.text
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM archives").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 1
        assert (
            connection.execute("SELECT status FROM runs WHERE run_id='run-one'").fetchone()[0]
            == "STOPPED"
        )
