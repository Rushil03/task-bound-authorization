"""Runtime approver eligibility is checked against current trusted state."""

from fastapi.testclient import TestClient

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.gateway.approver_runtime import load_approver_runtime
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approver_control import headers, pending, token
from tests.identity.test_compile import setup as setup


def test_approver_runtime_reloads_eligibility_before_review_and_decision(authority, tmp_path):
    approval, _, _ = pending(authority)
    directory_path = tmp_path / "approvers.json"

    def write_directory(active):
        directory_path.write_bytes(
            canonical_bytes(
                {
                    "schema_version": 1,
                    "entries": [
                        {
                            "schema_version": 1,
                            "actor_id": "reviewer-1",
                            "role": approval.approver_role,
                            "workflow_ids": [approval.authority.workflow_id],
                            "active": active,
                        }
                    ],
                }
            )
        )

    write_directory(True)
    key_path = tmp_path / "approver.key"
    key_path.write_bytes(b"p" * 32)
    key_path.chmod(0o600)
    config_path = tmp_path / "approver.json"
    config_path.write_bytes(
        canonical_bytes(
            {
                "control_database_path": str(authority[0].path),
                "directory_path": str(directory_path),
                "approver_key_path": str(key_path),
                "approver_issuer": "test-approver-issuer",
                "approver_key_id": "approver-key",
            }
        )
    )
    app, settings = load_approver_runtime(config_path, clock=lambda: authority[7][0])
    assert settings.host == "127.0.0.1"
    client = TestClient(app)
    path = f"/v1/approver/approvals/{approval.approval_id}"
    reviewer = token(run=approval.authority.run_id, role=approval.approver_role)
    assert client.get(path, headers=headers(reviewer)).status_code == 200
    write_directory(False)
    assert client.get(path, headers=headers(reviewer)).status_code == 404
    denied = client.post(
        path + "/decision",
        headers={**headers(reviewer), "Content-Type": "application/json"},
        content=canonical_bytes(
            {"schema_version": 1, "command_id": "runtime-decision", "decision": "APPROVED"}
        ),
    )
    assert denied.status_code == 404
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0
