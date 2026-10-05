"""Private stopped-run provider/host/gateway capture, without study completion claims."""

import argparse
import json
import os
from pathlib import Path

from pydantic import model_validator

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, VersionedModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.captured_run import CapturedRunBundle, collect_captured_run
from least_privilege_agent.harness.conversation_input import (
    ConversationInputAnchor,
    PreparedConversationInput,
)
from least_privilege_agent.harness.provider_lineage import (
    ProviderCallLineageReport,
    reconcile_provider_calls,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.submissions import HostLedger
from least_privilege_agent.harness.turn_ledger import ProviderTurnHistory, ProviderTurnLedger
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from least_privilege_agent.tools.database import Database


class CapturedProviderRun(VersionedModel):
    run: CapturedRunBundle
    input_anchor: ConversationInputAnchor
    provider_history: ProviderTurnHistory
    lineage: ProviderCallLineageReport

    @model_validator(mode="after")
    def exact_retained_population(self):
        run, anchor, history = self.run.registered_run, self.input_anchor, self.provider_history
        if (
            not self.run.effects.run_stopped
            or not history.intents
            or anchor.run_id != run.run_id
            or anchor.trial_attempt_id != run.trial_attempt_id
            or anchor.run_snapshot_digest != digest(run)
            or any(
                (i.request.run_id, i.request.trial_attempt_id, i.request.conversation_id)
                != (run.run_id, run.trial_attempt_id, anchor.conversation_id)
                for i in history.intents
            )
        ):
            raise ValueError("provider capture lacks one stopped anchored run")
        first = min(history.intents, key=lambda i: i.request.turn_index)
        if (
            first.prepared_input is None
            or first.prepared_input.registered_run != run
            or digest(first.prepared_input) != anchor.artifact_sha256
        ):
            raise ValueError("provider capture differs from the trusted initial input")
        if not {o.attempt_id for o in history.outcomes}.issubset(
            {c.attempt_id for c in history.dispatch_claims}
        ):
            raise ValueError("provider capture outcome lacks a durable claim")
        if self.lineage != reconcile_provider_calls(history, self.run.commands):
            raise ValueError("provider capture lineage differs from retained records")
        return self


def collect_captured_provider_run(
    control, business, host_ledger, provider_ledger, run_id, *, max_bytes
):
    run = collect_captured_run(control, business, host_ledger, run_id, max_bytes=max_bytes)
    if not run.effects.run_stopped:
        raise ValueError("stop the run before provider capture")
    history = provider_ledger.verified_history()
    with control.transaction() as connection:
        row = connection.execute(
            "SELECT conversation_id,payload,payload_digest FROM conversation_input_anchors "
            "WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if (
            row is None
            or not isinstance(row["payload"], bytes)
            or len(row["payload"]) > MAX_WIRE_BYTES
        ):
            raise ValueError("provider capture lacks its trusted input anchor")
        anchor = parse_wire(ConversationInputAnchor, row["payload"])
        if (
            digest(anchor) != row["payload_digest"]
            or anchor.conversation_id != row["conversation_id"]
        ):
            raise ValueError("provider capture input anchor checksum mismatch")
    prepared = read_json_artifact(
        PreparedConversationInput,
        control.path.resolve().with_suffix(".conversations") / f"{run_id}.conversation.json",
        expected_sha256=anchor.artifact_sha256,
        max_bytes=2 * MAX_WIRE_BYTES,
        max_values=100_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if not any(i.prepared_input == prepared for i in history.intents):
        raise ValueError("provider capture history lacks the exact anchored input")
    if sum(len(canonical_bytes(v)) for v in (run, history, anchor)) > max_bytes:
        raise ValueError("provider capture inputs exceed aggregate byte ceiling")
    result = CapturedProviderRun(
        run=run,
        input_anchor=anchor,
        provider_history=history,
        lineage=reconcile_provider_calls(history, run.commands),
    )
    if len(canonical_bytes(result)) > max_bytes:
        raise ValueError("provider capture exceeds aggregate byte ceiling")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("control", "business", "host-ledger-dir", "provider-ledger-dir", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--max-bytes", type=int, required=True)
    parser.add_argument("--max-values", type=int, required=True)
    args = parser.parse_args()
    if (
        not args.control.is_file()
        or not args.business.is_file()
        or not (args.provider_ledger_dir / "provider-turns.sqlite").is_file()
    ):
        parser.error("existing private source stores are required")
    record = collect_captured_provider_run(
        ControlStore(args.control),
        Database(args.business),
        HostLedger(args.host_ledger_dir),
        ProviderTurnLedger(args.provider_ledger_dir),
        args.run_id,
        max_bytes=args.max_bytes,
    )
    checksum = publish_private_inventory(
        CapturedProviderRun,
        record,
        args.output,
        max_bytes=args.max_bytes,
        max_values=args.max_values,
    )
    print(
        json.dumps(
            {
                "sha256": checksum,
                "closed_call_coverage": record.lineage.closed_call_coverage,
                "unresolved_provider_attempt_ids": record.lineage.unresolved_provider_attempt_ids,
            }
        )
    )


if __name__ == "__main__":
    main()
