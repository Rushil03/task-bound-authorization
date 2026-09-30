"""Corrupt durable evidence stops HIGH dispatch and protected release."""

import pytest

from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_transitions import _resolve
from tests.gateway.test_high_approval_admission import pending
from tests.gateway.test_task_action import runtime
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-POST-ADMISSION-INTEGRITY")


@pytest.mark.parametrize("cut", ["before_dispatch", "after_dispatch"])
@pytest.mark.parametrize("record", ["approval", "admission"])
def test_corrupt_post_admission_evidence_never_dispatches_again_or_releases(
    authority, monkeypatch, cut, record
):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-integrity", "APPROVED")
    authority[7][0] = 102
    orchestrator = runtime(authority)
    original_dispatch = orchestrator.dispatcher.dispatch

    def corrupt():
        with authority[0].transaction() as connection:
            if record == "approval":
                connection.execute("DROP TRIGGER approval_events_no_update")
                connection.execute(
                    "UPDATE approval_events SET event_digest=? WHERE approval_id=?",
                    ("0" * 64, approval.approval_id),
                )
            else:
                connection.execute("DROP TRIGGER admissions_no_update")
                connection.execute(
                    "UPDATE admissions SET intent_digest=? WHERE operation_id=?",
                    ("0" * 64, proposal.operation_id),
                )

    def dispatch(operation_id):
        if cut == "before_dispatch":
            corrupt()
        state = original_dispatch(operation_id)
        if cut == "after_dispatch":
            corrupt()
        return state

    monkeypatch.setattr(orchestrator.dispatcher, "dispatch", dispatch)
    response = orchestrator.execute(agent, "key-1", action("send_external"), max_result_bytes=1000)
    assert response.status == "outcome_unknown" and response.result is None
    assert response.stage == ("execution" if cut == "before_dispatch" else "result_release")
    assert response.operation_id == proposal.operation_id
    assert response.do_not_retry_as_new_operation
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == (
            0 if cut == "before_dispatch" else 1
        )


def test_corrupt_cached_admission_preserves_original_operation_without_second_effect(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-integrity", "APPROVED")
    authority[7][0] = 102
    orchestrator: TaskActionOrchestrator = runtime(authority)
    first = orchestrator.execute(agent, "key-1", action("send_external"), max_result_bytes=1000)
    assert first.status == "executed"
    with authority[0].transaction() as connection:
        connection.execute("DROP TRIGGER admissions_no_update")
        connection.execute(
            "UPDATE admissions SET intent_digest=? WHERE operation_id=?",
            ("0" * 64, proposal.operation_id),
        )
    retry = orchestrator.execute(agent, "key-1", action("send_external"), max_result_bytes=1000)
    assert retry.status == "outcome_unknown" and retry.result is None
    assert retry.operation_id == proposal.operation_id and retry.do_not_retry_as_new_operation
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
