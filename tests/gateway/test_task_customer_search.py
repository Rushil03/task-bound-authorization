"""Actual task gateway/tool search checks with retained business effects."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.gateway.prepare import prepare_task_proposal
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import admit
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_baseline_action import client as baseline_client
from tests.gateway.test_baseline_admit import baseline_for
from tests.gateway.test_baseline_admit import token_for as baseline_token
from tests.gateway.test_task_action import token_for
from tests.identity.test_compile import setup as setup


def search(*, query="", fields=("name",), cursor=None):
    return ACTION_ADAPTER.validate_python(
        {
            "schema_version": 1,
            "tool": "crm",
            "action": "search_customers",
            "resource": "collection:customers",
            "parameters": {"query": query, "fields": fields, "limit": 1, "cursor": cursor},
        }
    )


def test_scoped_customer_search_replays_and_never_reads_outsider(authority):
    gateway, token = client(authority), token_for(authority)
    first = post(gateway, token, key="scoped-search", body=search())
    assert first.status_code == 200, first.json()
    result = first.json()["result"]
    assert [r["resource"] for r in result["records"]] == ["customer:001"]
    assert result["next_cursor"] is None
    replay = post(gateway, token, key="scoped-search", body=search())
    assert replay.json()["operation_id"] == first.json()["operation_id"]
    assert replay.json()["result"] == result
    outside = post(gateway, token, key="outside-query", body=search(query="Customer 002"))
    assert outside.status_code == 200, outside.json()
    assert outside.json()["result"]["records"] == []
    engine = Engine(authority[1], cursor_key=b"c" * 32, clock=lambda: 101)
    for response in (first, outside):
        receipt = engine.receipt("run-1", response.json()["operation_id"])
        assert receipt is not None and receipt.outcome == "COMMITTED"
        assert all(e.resource == "customer:001" for e in receipt.effects)
    with authority[1].connect() as connection:
        before = connection.execute("SELECT count(*) FROM operations").fetchone()[0]
    rejected = post(gateway, token, key="extra-fields", body=search(fields=("name", "notes")))
    assert rejected.json()["status"] == "denied"
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == before


@pytest.mark.parametrize("resource", ["collection:customers", "customer:001"])
def test_search_admission_rechecks_marker_and_selected_customer_versions(authority, resource):
    control, business, credentials = authority[:3]
    token = token_for(authority)
    proposal = prepare_task_proposal(
        control,
        business,
        credentials,
        token,
        "stale-search",
        "stale-search-op",
        search(),
        max_result_bytes=1000,
    ).proposal
    assert {p.resource for p in proposal.preconditions} == {"collection:customers", "customer:001"}
    with business.transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", resource),
        )
    with pytest.raises(ValueError):
        admit(authority, token, proposal)
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_baseline_cursor_and_small_output_cap_stop_before_task_read(authority, setup, tmp_path):
    directory = tmp_path / "baseline-control"
    directory.mkdir()
    baseline = baseline_for(setup, directory, "BROAD")
    page = post(
        baseline_client(baseline), baseline_token(baseline), key="baseline-page", body=search()
    )
    assert page.status_code == 200, page.json()
    cursor = page.json()["result"]["next_cursor"]
    assert cursor
    failed = post(
        client(authority),
        token_for(authority),
        key="transplanted-cursor",
        body=search(cursor=cursor),
    )
    engine = Engine(authority[1], cursor_key=b"c" * 32, clock=lambda: 101)
    receipt = engine.receipt("run-1", failed.json()["operation_id"])
    assert receipt.outcome == "FAILED_NO_EFFECT" and receipt.reason == "invalid_cursor"
    assert receipt.effects == ()
    control, business, credentials = authority[:3]
    proposal = prepare_task_proposal(
        control,
        business,
        credentials,
        token_for(authority),
        "small-search",
        "small-search-op",
        search(),
        max_result_bytes=1,
    ).proposal
    admitted = admit(authority, token_for(authority), proposal)
    receipt = engine.execute(admitted.record.intent)
    assert receipt.outcome == "FAILED_NO_EFFECT" and receipt.effects == ()
