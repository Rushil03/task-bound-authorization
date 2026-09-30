"""Manual decisions display frozen JSON and require exact explicit confirmation."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admit import ApprovalRequired
from least_privilege_agent.gateway.operator_cli import (
    OperatorError,
    _base_url,
    _token_from_file,
    run_operator,
)
from least_privilege_agent.gateway.prepare import prepare_task_proposal
from tests.gateway.test_admit import action, admit
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approver_control import pending, system, token
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-OPERATOR-INTERFACE")


def _run(authority, answer, *, command="operator-command"):
    approval, proposal, _ = pending(authority)
    client, _ = system(authority)
    lines = []
    result = run_operator(
        client=client,
        base_url="https://approver.test",
        token=token(run=approval.authority.run_id, role=approval.approver_role),
        approval_id=approval.approval_id,
        command_id=command,
        read_line=lambda prompt: answer(approval),
        write_line=lines.append,
    )
    return result, approval, proposal, lines


@pytest.mark.parametrize("choice,target", [("APPROVE", "APPROVED"), ("REJECT", "REJECTED")])
def test_exact_confirmation_sends_one_bound_decision(authority, choice, target):
    result, approval, proposal, lines = _run(
        authority,
        lambda item: f"{choice} {item.approval_id} {item.bound_digest}",
    )
    assert result == target
    display = "\n".join(lines)
    assert approval.approval_id in display
    assert approval.bound_digest in display
    assert proposal.action.resource in display
    assert "preconditions" in display and "recipient" in display
    assert "operator-command" in display
    assert "Bearer " not in display
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0


@pytest.mark.parametrize("answer", ["APPROVE", "yes", "APPROVE wrong-id wrong-digest", ""])
def test_inexact_or_missing_confirmation_never_sends_decision(authority, answer):
    result, _, _, lines = _run(authority, lambda item: answer)
    assert result == "cancelled"
    assert "Cancelled; no decision was sent." in lines
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_committed_command_retries_after_lost_response_without_new_decision(authority):
    approval, _, _ = pending(authority)
    client, _ = system(authority)
    credential = token(run=approval.authority.run_id, role=approval.approver_role)
    lines = []
    options = {
        "client": client,
        "base_url": "https://approver.test",
        "token": credential,
        "approval_id": approval.approval_id,
        "read_line": lambda prompt: f"APPROVE {approval.approval_id} {approval.bound_digest}",
        "write_line": lines.append,
    }
    assert run_operator(**options, command_id="retry-1") == "APPROVED"
    assert run_operator(**options, command_id="retry-1") == "APPROVED"
    with pytest.raises(OperatorError, match="only the original command ID"):
        run_operator(**options)
    with pytest.raises(OperatorError, match="retry only with command ID retry-2"):
        run_operator(**options, command_id="retry-2")
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_untrusted_message_content_is_escaped_in_terminal_display(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    payload = action("send_external").model_dump(mode="json")
    payload["parameters"]["body"] = "Synthetic \x1b[31m command"
    candidate = prepare_task_proposal(
        authority[0],
        authority[1],
        authority[2],
        agent,
        "escape-key",
        "escape-operation",
        parse_wire(ACTION_ADAPTER, canonical_bytes(payload)),
        max_result_bytes=1000,
    ).proposal
    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, agent, candidate)
    approval = raised.value.approval
    client, _ = system(authority)
    lines = []
    result = run_operator(
        client=client,
        base_url="https://approver.test",
        token=token(run=approval.authority.run_id, role=approval.approver_role),
        approval_id=approval.approval_id,
        read_line=lambda prompt: "",
        write_line=lines.append,
    )
    assert result == "cancelled"
    display = "\n".join(lines)
    assert "\x1b" not in display and "\\u001b" in display
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_credential_file_rejects_group_access_and_symlink(tmp_path):
    path = tmp_path / "approver.token"
    path.write_text("synthetic-token\n")
    path.chmod(0o600)
    assert _token_from_file(path) == "synthetic-token"
    path.chmod(0o640)
    with pytest.raises(OperatorError, match="owner-only"):
        _token_from_file(path)
    path.chmod(0o600)
    link = tmp_path / "link.token"
    link.symlink_to(path)
    with pytest.raises(OperatorError, match="unavailable or invalid"):
        _token_from_file(link)


@pytest.mark.parametrize(
    "url",
    [
        "http://approver.test",
        "https://user@approver.test",
        "https://approver.test/x",
        "https://approver.test:99999",
    ],
)
def test_operator_requires_bare_https_origin(url):
    with pytest.raises(OperatorError, match="bare HTTPS"):
        _base_url(url)
