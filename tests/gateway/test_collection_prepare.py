"""Baseline search proposals freeze a complete collection before any admission."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.baseline_admit import admit_baseline_operation
from least_privilege_agent.gateway.baseline_prepare import prepare_baseline_proposal
from least_privilege_agent.gateway.prepare import ProposalUnavailable
from least_privilege_agent.gateway.proposals import ProposalConflict
from least_privilege_agent.identity.lifecycle import RunStop
from least_privilege_agent.tools.actions import SEARCHES
from tests.gateway.test_baseline_admit import baseline as baseline
from tests.gateway.test_baseline_admit import token_for
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-COLLECTION-PROPOSAL")

CASES = (
    ("crm", "search_tickets", "tickets"),
    ("crm", "search_customers", "customers"),
    ("hr", "search_employees", "employees"),
    ("files", "list_files", "files"),
)


def grant_searches(baseline):
    credentials = baseline[2]
    catalog = credentials.principals
    actions = tuple(ActionKey(tool=tool, action=name) for tool, name, _ in CASES)

    def union(existing):
        by_key = {(a.tool, a.action): a for a in (*existing, *actions)}
        return tuple(by_key[key] for key in sorted(by_key))

    credentials.principals = catalog.model_copy(
        update={
            "broad_entitlements": union(catalog.broad_entitlements),
            "roles": tuple(
                r.model_copy(update={"entitlements": union(r.entitlements)}) for r in catalog.roles
            ),
            "agents": tuple(
                a.model_copy(update={"entitlements": union(a.entitlements)}) for a in catalog.agents
            ),
        }
    )


def search(tool="crm", name="search_tickets", collection="tickets", *, query="needle", fields=()):
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": tool,
                "action": name,
                "resource": f"collection:{collection}",
                "parameters": {"query": query, "fields": list(fields), "limit": 2},
            }
        ),
    )


def prepare(
    baseline, token, act=None, *, key="search-1", operation="search-operation-1", limit=1000
):
    return prepare_baseline_proposal(
        *baseline[:3], token, key, operation, act or search(), max_result_bytes=limit
    )


@pytest.mark.parametrize("tool,name,collection", CASES)
def test_each_search_binds_marker_and_every_member(baseline, tool, name, collection):
    grant_searches(baseline)
    token = token_for(baseline)
    proposal = prepare(baseline, token, search(tool, name, collection)).proposal
    snapshot = baseline[1].collection_members("run-1", collection)
    selected = {item.resource: item for item in proposal.constraints.resources}
    assert proposal.preconditions[0].resource == f"collection:{collection}"
    assert proposal.preconditions[0].version == snapshot.version
    assert set(selected) == {proposal.action.resource, *(m.resource for m in snapshot.members)}
    assert selected[proposal.action.resource].read_fields == ()
    assert tuple((p.resource, p.version) for p in proposal.preconditions[1:]) == tuple(
        (m.resource, m.version) for m in snapshot.members
    )
    assert proposal.action.action in SEARCHES
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0


def test_nonmatching_query_still_binds_all_members_and_replay_freezes_versions(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    act = search(query="does-not-match-anything", fields=("subject",))
    first = prepare(baseline, token, act).proposal
    with baseline[1].transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", first.preconditions[1].resource),
        )
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "collection:tickets"),
        )
    repeated = prepare(baseline, token, act, operation="ignored-operation")
    assert repeated.reused and repeated.proposal == first
    second = prepare(baseline, token, act, key="search-2", operation="search-operation-2")
    assert second.proposal.preconditions != first.preconditions
    assert len(second.proposal.constraints.resources) == len(first.constraints.resources)


def test_changed_content_or_output_limit_conflicts_with_original_key(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    prepare(baseline, token)
    with pytest.raises(ProposalConflict):
        prepare(baseline, token, search(query="changed"))
    with pytest.raises(ProposalConflict):
        prepare(baseline, token, limit=999)


def test_entitlement_and_run_stop_reject_new_search_proposals(baseline):
    token = token_for(baseline)
    with pytest.raises(ProposalUnavailable):
        prepare(baseline, token)
    grant_searches(baseline)
    baseline[0].stop_run(
        RunStop(command_id="stop-search", run_id="run-1", expected_revision=0, expected_epoch=0),
        actor="controller-1",
        now=102,
    )
    with pytest.raises(ValueError):
        prepare(baseline, token)


def test_seventeen_members_are_selected_without_truncation(baseline):
    grant_searches(baseline)
    db = baseline[1]
    source = db.collection_members("run-1", "tickets").members[0].resource
    existing = len(db.collection_members("run-1", "tickets").members)
    with db.transaction() as connection:
        for index in range(17 - existing):
            new_id = f"ticket:synthetic-{index:03}"
            connection.execute(
                "INSERT INTO resources SELECT run_id,?,kind,version,metadata,deleted "
                "FROM resources WHERE run_id=? AND resource=?",
                (new_id, "run-1", source),
            )
            connection.execute(
                "INSERT INTO crm SELECT run_id,?,field,value FROM crm "
                "WHERE run_id=? AND resource=?",
                (new_id, "run-1", source),
            )
    proposal = prepare(baseline, token_for(baseline)).proposal
    assert len(proposal.preconditions) == 18
    assert len(proposal.constraints.resources) == 18


def test_incomplete_or_unclassified_member_metadata_rejects_proposal(baseline):
    grant_searches(baseline)
    db = baseline[1]
    member = db.collection_members("run-1", "tickets").members[0].resource
    with db.transaction() as connection:
        row = connection.execute(
            "SELECT metadata FROM resources WHERE run_id=? AND resource=?", ("run-1", member)
        ).fetchone()
        import json

        metadata = json.loads(row["metadata"])
        metadata["field_sensitivity"].pop("subject")
        connection.execute(
            "UPDATE resources SET metadata=? WHERE run_id=? AND resource=?",
            (json.dumps(metadata), "run-1", member),
        )
    with pytest.raises(ValueError):
        prepare(baseline, token_for(baseline), search(fields=("subject",)))


def test_collection_proposals_remain_non_executable_until_admission_gate(baseline):
    grant_searches(baseline)
    token = token_for(baseline)
    proposal = prepare(baseline, token).proposal
    control, business, credentials, _, workflows, risk, snapshot, _ = baseline
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
    admitted = admit_baseline_operation(
        control,
        business,
        credentials,
        token,
        proposal,
        workflows,
        risk,
        snapshot,
        decision_id="decision-search",
        tool_attempt_id="attempt-search",
    )
    assert admitted.record.decision.effect == "ALLOW"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
