from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from conftest import ACTIONS

from least_privilege_agent.contracts.serialization import canonical_bytes


@pytest.mark.gate_case("P02-RECEIPTS")
def test_metadata_credential_cannot_execute_business_action(post, token, intent, db):
    result = post("/v1/operations", intent("write_file"), bearer=token("lpa-metadata"))
    assert result.status_code == 401
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


@pytest.mark.gate_case("P02-ACTIONS")
@pytest.mark.parametrize("action", list(ACTIONS))
def test_all_actions_through_authenticated_real_service(action, post, intent, db):
    if action in ("create_payment", "revoke_role"):
        prerequisite = "approve_invoice" if action == "create_payment" else "grant_role"
        assert post("/v1/operations", intent(prerequisite)).json()["outcome"] == "COMMITTED"
    request = intent(action)
    result = post("/v1/operations", request)
    assert result.status_code == 200, result.text
    assert result.json()["outcome"] == "COMMITTED"
    assert result.headers["cache-control"] == "no-store"
    state = db.snapshot_hash("run-one")
    assert post("/v1/operations", request).json() == result.json()
    assert db.snapshot_hash("run-one") == state


@pytest.mark.gate_case("P02-RECEIPTS")
@pytest.mark.parametrize(
    "corruption",
    [
        "signature",
        "audience",
        "issuer",
        "type",
        "kid",
        "algorithm",
        "expired",
        "future",
        "long-life",
        "bool-date",
        "float-date",
        "string-date",
        "extra",
        "missing",
        "wrong-run",
        "admin-key",
    ],
)
def test_invalid_credentials_never_reach_the_journal(corruption, post, client, token, intent, db):
    changes, headers, key = {}, {}, None
    if corruption == "signature":
        key = b"x" * 32
    if corruption == "audience":
        changes["aud"] = "lpa-agent"
    if corruption == "issuer":
        changes["iss"] = "wrong-issuer"
    if corruption == "type":
        headers["typ"] = "JWT"
    if corruption == "kid":
        headers["kid"] = "unknown-key"
    if corruption == "algorithm":
        headers["alg"] = "HS384"
        key = b"g" * 64
    if corruption == "expired":
        changes["exp"] = 100
    if corruption == "future":
        changes["nbf"] = 101
    if corruption == "long-life":
        changes["exp"] = 401
    if corruption == "bool-date":
        changes["iat"] = True
    if corruption == "float-date":
        changes["iat"] = 100.0
    if corruption == "string-date":
        changes["iat"] = "100"
    if corruption == "extra":
        changes["role"] = "admin"
    if corruption == "missing":
        changes["jti"] = None
    if corruption == "wrong-run":
        changes["run_id"] = "other-run"
    bearer = token(
        "lpa-fixture-admin" if corruption == "admin-key" else "lpa-tool",
        changes=changes,
        headers=headers,
        key=key,
    )
    request = intent("write_file")
    result = post("/v1/operations", request, bearer=bearer)
    assert result.status_code == 401, result.text
    assert result.json() == {"status": "invalid_credential"}
    with db.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


@pytest.mark.gate_case("P02-RECEIPTS")
def test_authentication_is_required_even_for_cached_receipts(client, post, token, intent, clock):
    request = intent("write_file")
    assert post("/v1/operations", request).status_code == 200
    assert client.post("/v1/operations", content=canonical_bytes(request)).status_code == 401
    expired = token(changes={"exp": 100})
    assert post("/v1/operations", request, bearer=expired).status_code == 401
    assert client.get(f"/v1/operations/{request.proposal.operation_id}").status_code == 401
    duplicate = [
        ("authorization", "Bearer " + token()),
        ("authorization", "Bearer " + token()),
        ("content-type", "application/json"),
    ]
    assert (
        client.post(
            "/v1/operations", content=canonical_bytes(request), headers=duplicate
        ).status_code
        == 401
    )


@pytest.mark.gate_case("P02-RECEIPTS")
@pytest.mark.parametrize(
    "raw,status",
    [
        (b'{"proposal":1,"proposal":2}', 422),
        (b'{"n":NaN}', 422),
        (b'{"n":1.0}', 422),
        (b"x" * 65537, 413),
        (b'{"secret":"do-not-echo"}', 422),
    ],
)
def test_strict_body_validation_is_bounded_and_redacted(raw, status, client, token):
    result = client.post(
        "/v1/operations",
        content=raw,
        headers={"authorization": "Bearer " + token(), "content-type": "application/json"},
    )
    assert result.status_code == status
    assert "do-not-echo" not in result.text


@pytest.mark.gate_case("P02-RECEIPTS")
def test_streamed_size_limit_and_ambiguous_headers(client, token, intent):
    headers = {"authorization": "Bearer " + token(), "content-type": "application/json"}

    def chunks():
        yield b"x" * 40000
        yield b"x" * 40000

    assert client.post("/v1/operations", content=chunks(), headers=headers).status_code == 413
    headers["content-length"] = "9" * 5000
    assert client.post("/v1/operations", content=b"{}", headers=headers).status_code == 413
    headers.pop("content-length")
    headers["content-encoding"] = "gzip"
    assert client.post("/v1/operations", content=b"{}", headers=headers).status_code == 415
    duplicate = list(headers.items()) + [("content-type", "application/json")]
    assert client.post("/v1/operations", content=b"{}", headers=duplicate).status_code == 415


@pytest.mark.gate_case("P02-SEAL-RACE")
def test_service_missing_is_unknown_and_authenticated_seal_wins(client, post, token, intent, db):
    request = intent("write_file")
    path = f"/v1/operations/{request.proposal.operation_id}"
    missing = client.get(path, headers={"authorization": "Bearer " + token()})
    assert missing.status_code == 404
    assert missing.json()["status"] == "outcome_unknown"
    assert missing.json()["do_not_retry_as_new_operation"] is True
    assert post("/v1/operations/different/seal", request).status_code == 401
    assert post(path + "/seal", request, audience="lpa-fixture-admin").status_code == 401
    sealed = post(path + "/seal", request)
    assert sealed.json()["outcome"] == "FAILED_NO_EFFECT"
    assert post("/v1/operations", request).json() == sealed.json()
    assert db.versions("run-one")["file:001"] == 1


@pytest.mark.gate_case("P02-IDEMPOTENCY")
def test_concurrent_http_retries_apply_one_effect(post, intent, db):
    request = intent("reset_password")
    barrier = Barrier(2)

    def dispatch():
        barrier.wait(timeout=5)
        return post("/v1/operations", request).json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = [pool.submit(dispatch) for _ in range(2)]
        results = [first.result(timeout=10), second.result(timeout=10)]
    terminal = post("/v1/operations", request).json()
    assert any(r == terminal for r in results)
    assert all(r == terminal or r.get("status") == "outcome_unknown" for r in results)
    assert db.versions("run-one")["identity:001"] == 2


@pytest.mark.gate_case("P02-RECEIPTS")
def test_service_fault_is_unknown_and_does_not_echo_protected_details(
    post, intent, engine, db, monkeypatch
):
    before = db.snapshot_hash("run-one")

    def crash(*args):
        raise RuntimeError("test-only secret fault detail")

    monkeypatch.setattr(engine, "_persist", crash)
    result = post("/v1/operations", intent("write_file"))
    assert result.status_code == 503
    assert result.json() == {"status": "outcome_unknown", "do_not_retry_as_new_operation": True}
    assert "secret fault" not in result.text
    assert db.snapshot_hash("run-one") == before


@pytest.mark.gate_case("P02-OUTPUT")
@pytest.mark.parametrize("failure", ["byte-limit", "field-limit", "cursor"])
def test_service_rejects_projection_output_and_cursor_violations(failure, post, intent):
    if failure == "byte-limit":
        request, reason = intent("read_file", limit=1), "output_limit"
    elif failure == "cursor":
        request = intent("search_employees", parameters={"cursor": "untrusted"})
        reason = "invalid_cursor"
    else:
        request = intent("read_file")
        constraints = request.proposal.constraints
        selected = tuple(s.model_copy(update={"read_fields": ()}) for s in constraints.resources)
        request = request.model_copy(
            update={
                "proposal": request.proposal.model_copy(
                    update={"constraints": constraints.model_copy(update={"resources": selected})}
                )
            }
        )
        reason = "field_not_selected"
    result = post("/v1/operations", request)
    assert result.status_code == 200
    assert result.json()["reason"] == reason
    assert result.json()["effects"] == [] and result.json()["result"] is None


@pytest.mark.gate_case("P02-DEADLINE")
@pytest.mark.parametrize(
    "now,outcome", [(119, "COMMITTED"), (120, "FAILED_NO_EFFECT"), (121, "FAILED_NO_EFFECT")]
)
def test_service_enforces_deadline_with_valid_current_service_credential(
    now, outcome, post, clock, intent
):
    request = intent("write_file")
    clock.now = now
    result = post("/v1/operations", request)
    assert result.status_code == 200
    assert result.json()["outcome"] == outcome


@pytest.mark.gate_case("P02-SEAL-RACE")
def test_concurrent_http_dispatch_and_seal_return_same_terminal_receipt(post, intent, db):
    request = intent("write_file")
    barrier = Barrier(2)

    def compete(path):
        barrier.wait(timeout=5)
        result = post(path, request)
        assert result.status_code in (200, 503)
        return result.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(compete, "/v1/operations")
        second = pool.submit(compete, f"/v1/operations/{request.proposal.operation_id}/seal")
        receipt = first.result(timeout=10)
        sealed = second.result(timeout=10)
        assert sealed == receipt or sealed.get("status") == "outcome_unknown"
    assert db.versions("run-one")["file:001"] == (2 if receipt["outcome"] == "COMMITTED" else 1)


@pytest.mark.gate_case("P02-RECEIPTS")
def test_large_write_receipt_is_bounded_atomic_and_replayable(post, client, token, intent, db):
    from least_privilege_agent.contracts.protocol import Receipt
    from least_privilege_agent.contracts.serialization import parse_wire

    first = intent("write_file", parameters={"content": "a" * 32768})
    assert post("/v1/operations", first).json()["outcome"] == "COMMITTED"
    request = intent("write_file", parameters={"content": "b" * 32768})
    before = db.snapshot_hash("run-one")
    result = post("/v1/operations", request)
    receipt = parse_wire(Receipt, result.content)
    assert receipt.outcome == "FAILED_NO_EFFECT" and receipt.reason == "receipt_limit"
    assert db.snapshot_hash("run-one") == before
    assert post("/v1/operations", request).content == result.content
    fetched = client.get(
        f"/v1/operations/{request.proposal.operation_id}",
        headers={"authorization": "Bearer " + token()},
    )
    assert parse_wire(Receipt, fetched.content) == receipt


@pytest.mark.gate_case("P02-RECEIPTS")
def test_message_receipt_amplification_cannot_commit_unrecoverable_effect(post, intent, db):
    from least_privilege_agent.contracts.protocol import Receipt
    from least_privilege_agent.contracts.serialization import parse_wire

    assert (
        post("/v1/operations", intent("write_file", parameters={"content": "a" * 32768})).json()[
            "outcome"
        ]
        == "COMMITTED"
    )
    parameters = {
        "recipient": "employee-001@example.test",
        "cc": ["cc@example.test", "second@example.test"],
        "subject": "Synthetic message",
        "body": "Synthetic content",
        "attachments": ["file:001"],
    }
    before = db.snapshot_hash("run-one")
    request = intent("send_internal", parameters=parameters)
    result = post("/v1/operations", request)
    receipt = parse_wire(Receipt, result.content)
    assert receipt.reason == "receipt_limit"
    assert receipt.outcome == "COMMITTED"
    assert {(e.kind, e.resource) for e in receipt.effects} == {
        ("READ", "employee:001"),
        ("READ", "file:001"),
    }
    assert receipt.result is None and receipt.result_bytes == 4
    assert db.snapshot_hash("run-one") == before
    assert post("/v1/operations", request).content == result.content
    parameters["cc"] = []
    assert (
        post("/v1/operations", intent("send_internal", parameters=parameters)).json()["outcome"]
        == "COMMITTED"
    )
