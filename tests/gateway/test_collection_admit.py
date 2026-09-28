"""Baseline collection actions recheck complete authority before real tool access."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.baseline_admit import admit_baseline_operation
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_action_http import post
from tests.gateway.test_baseline_action import runtime
from tests.gateway.test_baseline_admit import baseline as baseline
from tests.gateway.test_baseline_admit import token_for
from tests.gateway.test_collection_prepare import grant_searches, prepare, search
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-COLLECTION-ADMISSION")


def http(baseline):
    return TestClient(create_app(runtime(baseline), per_operation_result_bytes=60000))


def query_action(
    tool="crm", name="search_tickets", collection="tickets", *, query="", limit=1, cursor=None
):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": tool,
                "action": name,
                "resource": f"collection:{collection}",
                "parameters": {
                    "query": query,
                    "limit": limit,
                    "fields": ["subject"] if collection == "tickets" else [],
                    "cursor": cursor,
                },
            }
        ),
    )


def admit(baseline, token, proposal):
    control, business, credentials, _, workflows, risk, snapshot, _ = baseline
    return admit_baseline_operation(
        control,
        business,
        credentials,
        token,
        proposal,
        workflows,
        risk,
        snapshot,
        decision_id="search-decision",
        tool_attempt_id="search-attempt",
    )


@pytest.mark.parametrize(
    "tool,name,collection",
    (
        ("crm", "search_tickets", "tickets"),
        ("crm", "search_customers", "customers"),
        ("hr", "search_employees", "employees"),
        ("files", "list_files", "files"),
    ),
)
def test_real_http_collection_search_and_replay(baseline, tool, name, collection):
    grant_searches(baseline)
    token = token_for(baseline)
    client = http(baseline)
    act = query_action(tool, name, collection, limit=10)
    first = post(client, token, key="search-one", body=act)
    second = post(client, token, key="search-one", body=act)
    assert first.status_code == second.status_code == 200, first.json()
    assert first.json()["result"] == second.json()["result"]
    assert first.json()["operation_id"] == second.json()["operation_id"]
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2


def test_signed_cursor_paginates_without_repeating_a_member(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    client = http(baseline)
    first = post(client, token, key="page-one", body=query_action())
    assert first.status_code == 200, first.json()
    result = first.json()["result"]
    assert len(result["records"]) == 1 and result["next_cursor"]
    second = post(client, token, key="page-two", body=query_action(cursor=result["next_cursor"]))
    assert second.status_code == 200, second.json()
    assert second.json()["result"]["records"][0]["resource"] != result["records"][0]["resource"]
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2


def test_tampered_cursor_has_no_protected_result_or_successful_effect(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    client = http(baseline)
    first = post(client, token, key="page-one", body=query_action())
    cursor = first.json()["result"]["next_cursor"]
    altered = cursor[:10] + ("A" if cursor[10] != "A" else "B") + cursor[11:]
    second = post(client, token, key="tampered", body=query_action(cursor=altered))
    assert second.status_code == 403 and second.json()["status"] == "denied"
    assert second.json()["result"] is None
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 1


def test_collection_version_change_invalidates_prior_cursor_binding(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    client = http(baseline)
    first = post(client, token, key="page-one", body=query_action())
    cursor = first.json()["result"]["next_cursor"]
    with baseline[1].transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
    second = post(client, token, key="page-two", body=query_action(cursor=cursor))
    assert second.status_code == 403 and second.json()["result"] is None
    repeated = post(client, token, key="page-one", body=query_action())
    assert repeated.status_code == 200 and repeated.json()["result"] == first.json()["result"]


def test_stale_member_or_marker_denies_first_admission_without_effect(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    proposal = prepare(baseline, token, search(query="")).proposal
    with baseline[1].transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", proposal.preconditions[1].resource),
        )
    with pytest.raises(AdmissionUnavailable, match="stale"):
        admit(baseline, token, proposal)
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_added_member_denies_original_complete_set(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    proposal = prepare(baseline, token).proposal
    db = baseline[1]
    source = proposal.preconditions[1].resource
    with db.transaction() as connection:
        connection.execute(
            "INSERT INTO resources SELECT run_id,?,kind,version,metadata,deleted "
            "FROM resources WHERE run_id=? AND resource=?",
            ("ticket:synthetic-new", "run-1", source),
        )
        connection.execute(
            "INSERT INTO crm SELECT run_id,?,field,value FROM crm WHERE run_id=? AND resource=?",
            ("ticket:synthetic-new", "run-1", source),
        )
    with pytest.raises(AdmissionUnavailable, match="stale"):
        admit(baseline, token, proposal)


def test_task_closure_does_not_block_baseline_search(baseline):
    grant_searches(baseline)
    bundle = baseline[3]
    baseline[0].transition(
        TaskTransition(
            command_id="close-search",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    baseline[-1][0] = bundle.task.expires_at + 1
    token = token_for(baseline)
    result = post(http(baseline), token, body=query_action(limit=10))
    assert result.status_code == 200, result.json()


def test_nonmatching_query_still_executes_with_empty_bounded_result(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    result = post(http(baseline), token, body=query_action(query="not-a-real-match"))
    assert result.status_code == 200, result.json()
    assert result.json()["result"]["records"] == []


def test_role_entitlement_loss_denies_first_admission(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    proposal = prepare(baseline, token).proposal
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={"roles": tuple(r.model_copy(update={"entitlements": ()}) for r in catalog.roles)}
    )
    if baseline[3].task.configuration == "STATIC_ROLE":
        with pytest.raises(AdmissionUnavailable):
            admit(baseline, token, proposal)
    else:
        assert admit(baseline, token, proposal).record.decision.effect == "ALLOW"
