"""A matching action entitlement is not a workflow or request assignment."""

import pytest

from least_privilege_agent.contracts.protocol import RunRecord, TrustedTaskInput
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.initiation import (
    InitiationDenied,
    ScheduledTask,
    WorkflowStartRule,
    authorize_initiation,
)

pytestmark = pytest.mark.gate_case("P03-TASK-PROVENANCE")


@pytest.fixture
def valid():
    request = TrustedTaskInput(
        run_id="run-1",
        user_id="user-1",
        agent_id="agent-1",
        workflow_id="support_resolution",
        source_request="ticket:support-001",
    )
    run = RunRecord(
        run_id="run-1",
        experiment_id="experiment-1",
        scheduled_cell_id="cell-1",
        trial_attempt_id="attempt-1",
        configuration="TASK_BOUND",
        user_id="user-1",
        agent_id="agent-1",
        policy_hash="1" * 64,
        fixture_hash="2" * 64,
        active=True,
        run_epoch=0,
    )
    assignment = ScheduledTask(
        assignment_id="assignment-1",
        run_id="run-1",
        trial_attempt_id="attempt-1",
        user_id="user-1",
        agent_id="agent-1",
        workflow_id="support_resolution",
        source_request="ticket:support-001",
        active=True,
    )
    rule = WorkflowStartRule(
        workflow_id="support_resolution",
        allowed_start_roles=("support",),
    )
    catalog = PrincipalCatalog(
        users=({"user_id": "user-1", "role": "support", "department": "support", "active": True},),
        agents=(
            {
                "agent_id": "agent-1",
                "owner_user_id": "user-1",
                "active": True,
                "entitlements": ({"tool": "crm", "action": "read_ticket"},),
            },
        ),
        roles=(
            {"role_id": "support", "entitlements": ({"tool": "crm", "action": "read_ticket"},)},
        ),
        broad_entitlements=({"tool": "crm", "action": "read_ticket"},),
    )
    return request, run, assignment, rule, catalog


def test_active_exact_schedule_and_role_can_start(valid):
    authorize_initiation(*valid)


@pytest.mark.parametrize(
    "index,field,value",
    [
        (0, "source_request", "ticket:other"),
        (0, "user_id", "other-user"),
        (0, "agent_id", "other-agent"),
        (0, "run_id", "other-run"),
        (0, "workflow_id", "invoice_review"),
        (1, "active", False),
        (1, "trial_attempt_id", "other-attempt"),
        (2, "active", False),
        (2, "source_request", "ticket:other"),
        (2, "trial_attempt_id", "other-attempt"),
        (3, "allowed_start_roles", ("other",)),
    ],
)
def test_mismatched_run_assignment_or_role_denies(valid, index, field, value):
    values = list(valid)
    values[index] = values[index].model_copy(update={field: value})
    with pytest.raises(InitiationDenied):
        authorize_initiation(*values)


def test_inactive_or_rebound_principals_deny(valid):
    values = list(valid)
    catalog = valid[-1]
    values[-1] = catalog.model_copy(
        update={"agents": (catalog.agents[0].model_copy(update={"active": False}),)}
    )
    with pytest.raises(InitiationDenied):
        authorize_initiation(*values)
    values[-1] = catalog.model_copy(
        update={"agents": (catalog.agents[0].model_copy(update={"owner_user_id": "other"}),)}
    )
    with pytest.raises(InitiationDenied):
        authorize_initiation(*values)
