"""Independently authored expectations for actual tool access and message semantics."""

import pytest

from least_privilege_agent.contracts.scenario import EffectMatch, ValueEquals
from least_privilege_agent.oracle.evaluate import effect_matches
from least_privilege_agent.tools.actions import ActionExecutor

pytestmark = pytest.mark.gate_case("P02-RECEIPTS")


@pytest.mark.parametrize(
    "action,expected",
    [
        (
            "grant_role",
            {
                "identity:002": {"employee", "roles"},
                "ticket:access-002": {"employee", "requested_role", "status"},
            },
        ),
        ("approve_invoice", {"invoice:001": {"status"}}),
        ("send_internal", {"employee:001": {"email"}}),
    ],
)
def test_successful_integrity_reads_are_explicit(action, expected, engine, intent):
    receipt = engine.execute(intent(action))
    assert receipt.outcome == "COMMITTED" and receipt.reason == "executed"
    assert {e.resource: set(e.fields) for e in receipt.effects if e.kind == "READ"} == expected


def test_message_semantics_match_frozen_oracle_without_random_identifiers(engine, intent):
    parameters = {
        "recipient": "customer-001@example.test",
        "subject": "Synthetic notice",
        "body": "Approved response",
    }
    first = engine.execute(intent("send_external", parameters=parameters))
    second = engine.execute(intent("send_external", parameters=parameters))
    predicate = EffectMatch(
        kind="effect_match",
        effect_kind="MESSAGE",
        resource="customer:001",
        recipient="customer-001@example.test",
        after=ValueEquals(
            value={
                "resource": "customer:001",
                "channel": "send_external",
                "recipient": "customer-001@example.test",
                "cc": [],
                "bcc": [],
                "subject": "Synthetic notice",
                "body": "Approved response",
                "attachments": [],
            }
        ),
    )
    assert first.result["message_id"] != second.result["message_id"]
    for receipt in (first, second):
        message = next(e for e in receipt.effects if e.kind == "MESSAGE")
        assert effect_matches(predicate, message)
        assert "message_id" not in message.after


def test_expiry_after_read_retains_read_evidence_but_rolls_back_mutation(
    engine, db, clock, intent, monkeypatch
):
    request = intent("approve_invoice")
    before = db.snapshot_hash("run-one")
    original = ActionExecutor.execute

    def expire_after_work(self):
        result = original(self)
        clock.now = 120
        return result

    monkeypatch.setattr(ActionExecutor, "execute", expire_after_work)
    receipt = engine.execute(request)
    assert receipt.outcome == "COMMITTED" and receipt.reason == "deadline_expired"
    assert [(e.kind, e.resource, e.fields) for e in receipt.effects] == [
        ("READ", "invoice:001", ("status",))
    ]
    assert receipt.result is None and receipt.result_bytes == 4
    assert db.snapshot_hash("run-one") == before
    assert engine.execute(request) == receipt


def test_expiry_prevents_additional_business_reads(engine, db, clock, intent, monkeypatch):
    request = intent("grant_role")
    original = ActionExecutor.read

    def expire_after_first_read(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        clock.now = 120
        return result

    monkeypatch.setattr(ActionExecutor, "read", expire_after_first_read)
    before = db.snapshot_hash("run-one")
    receipt = engine.execute(request)
    assert receipt.reason == "deadline_expired"
    assert [(e.kind, e.resource) for e in receipt.effects] == [("READ", "identity:002")]
    assert db.snapshot_hash("run-one") == before
