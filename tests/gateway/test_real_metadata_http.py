"""Composed actions bind fresh P02 business metadata under the gateway lock."""

import json

import pytest

from least_privilege_agent.contracts.metadata import MetadataRequest
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-REAL-METADATA")


def _metadata(authority):
    business, bundle = authority[1], authority[3]
    resources = tuple(record.resource for record in bundle.provenance.metadata.records)
    return business.metadata(bundle.task.run_id, MetadataRequest(resources=resources))


def test_new_http_proposal_uses_real_metadata_after_business_write(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    http = client(authority)
    before = _metadata(authority)
    written = post(http, token, key="metadata-write", body=action("update_ticket"))
    assert written.status_code == 200 and written.json()["status"] == "executed"
    after = _metadata(authority)
    assert after.records[0].version == before.records[0].version + 1
    assert after.records[0].facts.status == "resolved"

    read = post(http, token, key="metadata-read", body=action())
    assert read.status_code == 200 and read.json()["status"] == "executed"
    assert read.json()["result"] is not None
    replay = post(http, token, key="metadata-write", body=action("update_ticket"))
    assert replay.status_code == 200
    assert replay.json()["operation_id"] == written.json()["operation_id"]
    assert _metadata(authority).records[0].version == after.records[0].version
    with control.transaction() as connection:
        proposals = connection.execute("SELECT payload FROM proposals ORDER BY rowid").fetchall()
        assert len(proposals) == 2
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
    assert json.loads(proposals[1][0])["preconditions"][0]["version"] == after.records[0].version
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2


def test_changed_real_metadata_blocks_new_http_admission(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    before = _metadata(authority)
    customer = next(record for record in before.records if record.resource == "customer:001")
    assert customer.facts.contact_email == "customer-001@example.test"
    with business.transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field='email'",
            (json.dumps("changed@example.test"), bundle.task.run_id, customer.resource),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            (bundle.task.run_id, customer.resource),
        )
    fresh = _metadata(authority)
    assert (
        next(
            record for record in fresh.records if record.resource == customer.resource
        ).facts.contact_email
        == "changed@example.test"
    )
    denied = post(client(authority), token, key="metadata-changed", body=action())
    assert denied.status_code == 403 and denied.json()["status"] == "denied"
    assert denied.json()["result"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 0
