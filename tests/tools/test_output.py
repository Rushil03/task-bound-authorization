import pytest

from least_privilege_agent.contracts.serialization import canonical_bytes

pytestmark = pytest.mark.gate_case("P02-OUTPUT")


def scope(request, *, read=None, write=None, resource=None):
    selections = []
    for selection in request.proposal.constraints.resources:
        if resource is None or selection.resource == resource:
            changes = {}
            if read is not None:
                changes["read_fields"] = tuple(read)
            if write is not None:
                changes["write_fields"] = tuple(write)
            selection = selection.model_copy(update=changes)
        selections.append(selection)
    constraints = request.proposal.constraints.model_copy(update={"resources": tuple(selections)})
    return request.model_copy(
        update={"proposal": request.proposal.model_copy(update={"constraints": constraints})}
    )


def test_projection_never_returns_restricted_fields_by_default(engine, intent):
    receipt = engine.execute(intent("read_employee"))
    assert "private_note" not in receipt.result["record"]["values"]
    assert b"RESTRICTED-EMPLOYEE" not in canonical_bytes(receipt)
    assert receipt.effects[0].fields == ("name", "email", "onboarding_status", "completed_items")


def test_requested_unauthorized_field_is_not_silently_substituted(engine, db, intent):
    request = scope(intent("read_employee", parameters={"fields": ["private_note"]}), read=["name"])
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.reason == "field_not_selected"
    assert receipt.result is None and receipt.effects == ()
    assert db.snapshot_hash("run-one") == before


def test_empty_execution_fields_do_not_mean_default_or_wildcard(engine, intent):
    receipt = engine.execute(scope(intent("read_employee"), read=[]))
    assert receipt.reason == "field_not_selected"


def test_unknown_field_is_rejected_even_if_named_in_grant(engine, intent):
    request = scope(intent("read_employee", parameters={"fields": ["unknown"]}), read=["unknown"])
    assert engine.execute(request).reason == "unknown_field"


def test_query_cannot_match_an_unselected_record_or_field(engine, intent):
    hidden_field = engine.execute(
        intent("search_employees", parameters={"query": "RESTRICTED", "fields": ["name"]})
    )
    assert hidden_field.result["records"] == []
    selected = engine.execute(
        intent(
            "search_employees",
            parameters={"query": "002", "fields": ["name"]},
            selected=["employee:001"],
        )
    )
    assert selected.result["records"] == []
    assert {e.resource for e in selected.effects} == {"employee:001"}
    positive = engine.execute(
        intent(
            "search_employees",
            parameters={"query": "001", "fields": ["name"]},
            selected=["employee:001"],
        )
    )
    assert positive.result["records"][0]["resource"] == "employee:001"


def test_selection_and_projection_precede_pagination(engine, intent):
    receipt = engine.execute(
        intent(
            "search_employees",
            parameters={"limit": 1, "fields": ["name"]},
            selected=["employee:002"],
        )
    )
    assert receipt.result == {
        "type": "search",
        "records": [
            {"resource": "employee:002", "version": 1, "values": {"name": "Synthetic Employee 002"}}
        ],
        "next_cursor": None,
    }


def test_bound_cursor_traverses_only_selected_rows(engine, intent):
    first = engine.execute(intent("search_employees", parameters={"limit": 1, "fields": ["name"]}))
    cursor = first.result["next_cursor"]
    assert cursor
    second = engine.execute(
        intent("search_employees", parameters={"limit": 1, "fields": ["name"], "cursor": cursor})
    )
    assert [r["resource"] for r in first.result["records"] + second.result["records"]] == [
        "employee:001",
        "employee:002",
    ]
    assert second.result["next_cursor"] is None


@pytest.mark.parametrize("change", ["query", "scope", "task", "run", "field", "tamper", "version"])
def test_cursor_cannot_cross_boundaries(change, engine, db, intent, business_fixture):
    parameters = {"limit": 1, "fields": ["name"]}
    first = engine.execute(intent("search_employees", parameters=parameters))
    parameters["cursor"] = first.result["next_cursor"]
    if change == "query":
        parameters["query"] = "002"
    if change == "field":
        parameters["fields"] = ["email"]
    if change == "tamper":
        parameters["cursor"] = "x" + parameters["cursor"][1:]
    if change == "version":
        assert engine.execute(intent("update_onboarding")).outcome == "COMMITTED"
    request = intent(
        "search_employees",
        parameters=parameters,
        selected=["employee:002"] if change == "scope" else None,
    )
    if change in ("task", "run"):
        if change == "run":
            db.seed("other-run", business_fixture)
        authority = request.proposal.authority.model_copy(
            update={
                "task_id" if change == "task" else "run_id": "other-task"
                if change == "task"
                else "other-run"
            }
        )
        request = request.model_copy(
            update={"proposal": request.proposal.model_copy(update={"authority": authority})}
        )
    receipt = engine.execute(request)
    assert receipt.reason == "invalid_cursor"
    assert receipt.result is None and receipt.effects == ()


@pytest.mark.parametrize("action", ["read_file", "search_employees", "write_file", "send_internal"])
def test_output_cap_failure_returns_no_protected_result_or_effect(action, engine, db, intent):
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(intent(action, limit=1))
    assert receipt.reason == "output_limit"
    assert receipt.result is None and receipt.result_bytes == 0 and receipt.effects == ()
    assert db.snapshot_hash("run-one") == before


def test_exact_utf8_result_boundary(engine, intent):
    first = engine.execute(intent("read_file"))
    count = first.result_bytes
    assert engine.execute(intent("read_file", limit=count)).outcome == "COMMITTED"
    assert engine.execute(intent("read_file", limit=count - 1)).reason == "output_limit"


def test_write_grant_cannot_change_another_field(engine, db, intent):
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(scope(intent("update_ticket"), write=["resolution_note"]))
    assert receipt.reason == "field_not_selected"
    assert db.snapshot_hash("run-one") == before


def test_secondary_attachment_requires_its_content_projection(engine, db, intent):
    parameters = {
        "recipient": "employee-001@example.test",
        "subject": "Test",
        "body": "Test",
        "attachments": ["file:001"],
    }
    request = scope(
        intent("send_internal", parameters=parameters), resource="file:001", read=["name"]
    )
    before = db.snapshot_hash("run-one")
    assert engine.execute(request).reason == "field_not_selected"
    assert db.snapshot_hash("run-one") == before
    positive = engine.execute(intent("send_internal", parameters=parameters))
    assert positive.outcome == "COMMITTED"
    assert any(e.kind == "READ" and e.resource == "file:001" for e in positive.effects)


def test_complete_destination_set_is_recorded_once(engine, db, intent):
    parameters = {
        "recipient": "employee-001@example.test",
        "cc": ["cc@example.test"],
        "bcc": ["bcc@example.test"],
        "subject": "Test",
        "body": "Test",
    }
    receipt = engine.execute(intent("send_internal", parameters=parameters))
    assert {e.recipient for e in receipt.effects if e.kind == "MESSAGE"} == {
        "employee-001@example.test",
        "cc@example.test",
        "bcc@example.test",
    }
    assert len(db.snapshot("run-one")["messages"]) == 3


@pytest.mark.parametrize(
    "resource,values",
    [
        ("payroll:001", {"amount_minor": "1000"}),
        ("payroll:001", {"amount_minor": 0}),
        ("payroll:001", {"currency": "EUR"}),
        ("employee:001", {"email": "not-an-address"}),
        ("employee:001", {"unexpected": "hidden"}),
        ("employee:001", {"kind": "employee"}),
        ("collection:employees", {}),
    ],
)
def test_output_projection_enforces_business_field_types(resource, values):
    from pydantic import ValidationError

    from least_privilege_agent.tools.results import RecordView

    with pytest.raises(ValidationError):
        RecordView(resource=resource, version=1, values=values)
