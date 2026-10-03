"""Provider-call references are retained atomically with host submission intent."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.runtime import ToolCommand
from least_privilege_agent.harness.submissions import (
    HostLedger,
    HostSubmission,
    ProviderCallReference,
)


def submission(submission_id, provider_call):
    action = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "schema_version": 1,
                "tool": "crm",
                "action": "read_ticket",
                "resource": "ticket:support-001",
                "parameters": {"fields": ["status"]},
            }
        ),
    )
    command = ToolCommand(idempotency_key=f"idempotency-{submission_id}", action=action)
    return HostSubmission(
        submission_id=submission_id,
        run_id="run-1",
        trial_attempt_id="trial-1",
        principal_id="agent-1",
        recorded_at=1,
        command=command,
        command_digest=digest(command),
        worker_argv_digest="1" * 64,
        worker_deadline_seconds=30,
        worker_response_byte_limit=1024,
        provider_call=provider_call,
    )


@pytest.mark.gate_case("P07-PROVIDER-CALL-SUBMISSION")
def test_provider_call_reference_is_retained_once_with_submission(tmp_path):
    tmp_path.chmod(0o700)
    ledger = HostLedger(tmp_path)
    reference = ProviderCallReference(
        conversation_id="conversation-1",
        provider_attempt_id="attempt-1",
        provider_call_id="call-1",
        provider_request_digest="2" * 64,
    )
    first = submission("submission-1", reference)
    ledger.append(first)

    submissions, observations = ledger.verified_records()
    assert submissions == (first,)
    assert submissions[0].provider_call == reference
    assert observations == ()

    with pytest.raises(sqlite3.IntegrityError):
        ledger.append(submission("submission-2", reference))


@pytest.mark.gate_case("P07-PROVIDER-CALL-SUBMISSION")
def test_existing_host_ledger_adds_call_uniqueness_column(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "submissions.sqlite"
    legacy_submission = submission("legacy-submission", None)
    legacy_payload = legacy_submission.model_dump(mode="json")
    legacy_payload.pop("provider_call")
    legacy_raw = canonical_bytes(legacy_payload)
    with sqlite3.connect(database) as connection:
        connection.executescript("""
            CREATE TABLE submissions (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                submission_id TEXT NOT NULL UNIQUE,
                payload BLOB NOT NULL,
                payload_digest TEXT NOT NULL
            );
            """)
        connection.execute(
            "INSERT INTO submissions(submission_id,payload,payload_digest) VALUES(?,?,?)",
            (legacy_submission.submission_id, legacy_raw, digest(legacy_payload)),
        )
    database.chmod(0o600)

    barrier = Barrier(2)

    def open_ledger(_):
        barrier.wait()
        return HostLedger(tmp_path)

    with ThreadPoolExecutor(max_workers=2) as executor:
        ledgers = tuple(executor.map(open_ledger, range(2)))
    ledger = ledgers[0]
    reference = ProviderCallReference(
        conversation_id="conversation-1",
        provider_attempt_id="attempt-1",
        provider_call_id="call-1",
        provider_request_digest="2" * 64,
    )
    ledger.append(submission("submission-1", reference))
    records = ledger.verified_records()[0]
    assert records[0].provider_call is None
    assert records[1].provider_call == reference
