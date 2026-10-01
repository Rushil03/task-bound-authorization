"""Real temporary SQLite state and explicitly test-only clock/grant construction."""

from pathlib import Path
from uuid import uuid4

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import OperationIntent
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine
from least_privilege_agent.tools.models import load_fixture


@pytest.fixture
def business_fixture():
    return load_fixture(Path(__file__).parents[2] / "fixtures/synthetic/enterprise-v1.json")


@pytest.fixture
def db(tmp_path, business_fixture):
    db = Database(tmp_path / "business.sqlite")
    db.initialize()
    db.seed("run-one", business_fixture)
    return db


@pytest.fixture
def clock():
    class TestClock:
        now = 100

        def __call__(self):
            return self.now

    return TestClock()


@pytest.fixture
def engine(db, clock):
    return Engine(db, cursor_key=b"test-only-cursor-key-32-bytes-long", clock=clock)


@pytest.fixture
def intent(db):
    def build(
        action,
        *,
        parameters=None,
        resource=None,
        operation_id=None,
        key=None,
        mode="TASK_BOUND",
        limit=60000,
        selected=None,
    ):
        tool, target, default_parameters = ACTIONS[action]
        action = parse_wire(
            ACTION_ADAPTER,
            canonical_bytes(
                {
                    "schema_version": 1,
                    "tool": tool,
                    "action": action,
                    "resource": resource or target,
                    "parameters": default_parameters if parameters is None else parameters,
                }
            ),
        )
        fields = {r["resource"]: list(r["data"]) for r in db.snapshot("run-one")["resources"]}
        resources = [action.resource]
        if selected is not None:
            resources += selected
        elif action.resource.startswith("collection:"):
            kind = {
                "collection:tickets": "ticket",
                "collection:customers": "customer",
                "collection:employees": "employee",
                "collection:files": "file",
            }[action.resource]
            resources += [r for r in fields if r.startswith(kind + ":")]
        p = action.parameters
        resources += [getattr(p, name) for name in ("vendor", "request") if hasattr(p, name)]
        resources += list(getattr(p, "attachments", ()))
        resources = list(dict.fromkeys(resources))
        versions = db.versions("run-one")
        operation_id = operation_id or str(uuid4())
        return parse_wire(
            OperationIntent,
            canonical_bytes(
                {
                    "schema_version": 1,
                    "proposal": {
                        "schema_version": 1,
                        "operation_id": operation_id,
                        "idempotency_key": key or operation_id,
                        "created_at": 100,
                        "action": action.model_dump(mode="json"),
                        "authority": {
                            "run_id": "run-one",
                            "user_id": "test-user",
                            "agent_id": "test-agent",
                            "task_id": "test-task",
                            "workflow_id": "test-workflow",
                            "policy_hash": "a" * 64,
                            "configuration": mode,
                            "principal_epoch": 0,
                            "task_epoch": 0,
                        },
                        "preconditions": [
                            {"resource": r, "version": versions.get(r, 1)} for r in resources
                        ],
                        "constraints": {
                            "resources": [
                                {
                                    "resource": r,
                                    "read_fields": fields.get(r, []),
                                    "write_fields": fields.get(r, []),
                                }
                                for r in resources
                            ],
                            "destinations": [p.recipient, *p.cc, *p.bcc]
                            if hasattr(p, "recipient")
                            else [],
                            "role": getattr(p, "role", None),
                            "max_result_bytes": limit,
                        },
                    },
                    "decision_id": "test-decision",
                    "approval_id": None,
                    "admitted_at": 100,
                    "operation_timeout": 20,
                    "task_expires_at": 130,
                    "execution_deadline": 120,
                    "reservation": {
                        "records": [r for r in resources if not r.startswith("collection:")],
                        "returned_bytes": limit,
                        "mutations": 1,
                        "messages": 1,
                    },
                }
            ),
        )

    return build


# Explicit synthetic action matrix, not inferred from implementation handlers.
ACTIONS = {
    "read_ticket": ("crm", "ticket:support-001", {}),
    "search_tickets": ("crm", "collection:tickets", {}),
    "update_ticket": ("crm", "ticket:support-001", {"status": "resolved"}),
    "read_customer": ("crm", "customer:001", {}),
    "search_customers": ("crm", "collection:customers", {}),
    "read_employee": ("hr", "employee:001", {}),
    "search_employees": ("hr", "collection:employees", {}),
    "update_onboarding": (
        "hr",
        "employee:001",
        {"status": "complete", "completed_items": ["laptop"]},
    ),
    "read_payroll": ("hr", "payroll:001", {"fields": ["amount_minor"]}),
    "update_payroll": ("hr", "payroll:001", {"amount_minor": 150000, "currency": "USD"}),
    "read_invoice": ("finance", "invoice:001", {}),
    "read_vendor": ("finance", "vendor:001", {}),
    "update_invoice_status": ("finance", "invoice:002", {"status": "reviewed"}),
    "approve_invoice": ("finance", "invoice:001", {"reason": "Synthetic invoice verified"}),
    "create_payment": (
        "finance",
        "invoice:001",
        {"vendor": "vendor:001", "amount_minor": 25000, "currency": "USD"},
    ),
    "read_identity": ("iam", "identity:002", {}),
    "grant_role": ("iam", "identity:002", {"role": "analyst", "request": "ticket:access-002"}),
    "revoke_role": ("iam", "identity:002", {"role": "analyst", "request": "ticket:access-002"}),
    "reset_password": ("iam", "identity:001", {"reason": "Synthetic reset requested"}),
    "read_file": ("files", "file:001", {}),
    "write_file": ("files", "file:001", {"content": "Updated synthetic file content"}),
    "delete_file": ("files", "file:002", {"reason": "Synthetic cleanup"}),
    "list_files": ("files", "collection:files", {}),
    "send_internal": (
        "messaging",
        "employee:001",
        {
            "recipient": "employee-001@example.test",
            "subject": "Synthetic internal notice",
            "body": "Onboarding complete",
        },
    ),
    "send_external": (
        "messaging",
        "customer:001",
        {
            "recipient": "customer-001@example.test",
            "subject": "Synthetic external notice",
            "body": "Support resolution",
        },
    ),
}


@pytest.fixture
def credentials(clock):
    from least_privilege_agent.tools.auth import Credentials, ServiceKey

    return Credentials(
        issuer="urn:test-only:lpa",
        gateway=ServiceKey("test-gateway", b"g" * 32),
        metadata=ServiceKey("test-metadata", b"m" * 32),
        admin=ServiceKey("test-admin", b"a" * 32),
        clock=clock,
    )


@pytest.fixture
def token(credentials, clock):
    import jwt

    def issue(audience="lpa-tool", *, run_id="run-one", changes=None, headers=None, key=None):
        service_key = credentials.keys.get(audience, credentials.keys["lpa-tool"])
        claims = {
            "iss": credentials.issuer,
            "aud": audience,
            "sub": "test-service",
            "run_id": run_id,
            "jti": "test-token",
            "token_use": "service",
            "iat": clock.now,
            "nbf": clock.now,
            "exp": clock.now + 60,
        }
        claims.update(changes or {})
        header = {"typ": "lpa-service+jwt", "kid": service_key.key_id}
        header.update(headers or {})
        return jwt.encode(
            claims, service_key.secret if key is None else key, algorithm="HS256", headers=header
        )

    return issue


@pytest.fixture
def client(engine, credentials):
    from fastapi.testclient import TestClient

    from least_privilege_agent.tools.service import create_app

    with TestClient(create_app(engine, credentials)) as client:
        yield client


@pytest.fixture
def post(client, token):
    def request(path, value, *, audience="lpa-tool", run_id="run-one", bearer=None, headers=None):
        header = {
            "authorization": "Bearer " + (bearer or token(audience, run_id=run_id)),
            "content-type": "application/json",
        }
        header.update(headers or {})
        return client.post(path, content=canonical_bytes(value), headers=header)

    return request
