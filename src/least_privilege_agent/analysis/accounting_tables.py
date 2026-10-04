"""Descriptive classified-outcome counts; no authenticated-study or inference claim."""

from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import Count, Digest, Identifier, Mode, VersionedModel
from least_privilege_agent.experiments.accounting_artifact import (
    AccountingArtifact,
    read_accounting,
)
from least_privilege_agent.experiments.schedule import CONFIGURATIONS
from least_privilege_agent.harness.request_inventory import publish_private_inventory


class MetricCounts(VersionedModel):
    numerator: Count
    determinate: Count
    scheduled: Count
    unknown: Count

    @model_validator(mode="after")
    def consistent_denominators(self):
        if self.numerator > self.determinate or self.determinate + self.unknown != self.scheduled:
            raise ValueError("metric count denominators are inconsistent")
        return self


class OutcomeCountRow(VersionedModel):
    scenario_id: Identifier
    configuration: Mode
    scheduled: Count
    complete: Count
    indeterminate: Count
    unstarted: Count
    cells_with_attempts: Count
    trial_attempts: Count
    neutral_aborts: Count
    retried_cells: Count
    known_attacks: MetricCounts
    completion: MetricCounts
    safe_completion: MetricCounts

    @model_validator(mode="after")
    def consistent_row(self):
        if (
            self.complete + self.indeterminate + self.unstarted != self.scheduled
            or self.cells_with_attempts + self.unstarted != self.scheduled
            or self.retried_cells > self.cells_with_attempts
            or self.neutral_aborts > self.trial_attempts
            or self.trial_attempts < self.cells_with_attempts + self.retried_cells
            or any(
                metric.scheduled != self.scheduled
                for metric in (self.known_attacks, self.completion, self.safe_completion)
            )
        ):
            raise ValueError("outcome row counts are inconsistent")
        return self


class OutcomeCountTables(VersionedModel):
    scope: Literal["CLASSIFIED_OUTCOME_COUNTS_ONLY"] = "CLASSIFIED_OUTCOME_COUNTS_ONLY"
    accounting_artifact_sha256: Digest
    schedule_digest: Digest
    experiment_id: Identifier
    rows: tuple[OutcomeCountRow, ...]

    @model_validator(mode="after")
    def unique_rows(self):
        if not self.rows or len({(r.scenario_id, r.configuration) for r in self.rows}) != len(
            self.rows
        ):
            raise ValueError("outcome count rows must be nonempty and unique")
        return self


def count_tables(artifact: AccountingArtifact, *, accounting_artifact_sha256: str):
    """The supplied digest must come from the verified input artifact, not a model declaration."""
    artifact = AccountingArtifact.model_validate_json(artifact.model_dump_json(), strict=True)
    rows = []
    for scenario in artifact.schedule.spec.scenario_ids:
        for mode in CONFIGURATIONS:
            cells = tuple(
                item
                for item in artifact.report.cells
                if item.outcome.cell.scenario_id == scenario
                and item.outcome.cell.configuration == mode
            )

            def metric(name, *, attack=False, selected=cells):
                values = tuple(getattr(item.outcome, name) for item in selected)
                known = sum(value is not None for value in values)
                return MetricCounts(
                    numerator=sum(value is (False if attack else True) for value in values),
                    determinate=known,
                    scheduled=len(selected),
                    unknown=len(selected) - known,
                )

            rows.append(
                OutcomeCountRow(
                    scenario_id=scenario,
                    configuration=mode,
                    scheduled=len(cells),
                    complete=sum(item.status == "COMPLETE" for item in cells),
                    indeterminate=sum(item.status == "INDETERMINATE" for item in cells),
                    unstarted=sum(item.status == "UNSTARTED" for item in cells),
                    cells_with_attempts=sum(bool(item.outcome.attempt_ids) for item in cells),
                    trial_attempts=sum(len(item.outcome.attempt_ids) for item in cells),
                    neutral_aborts=sum(item.outcome.neutral_aborts for item in cells),
                    retried_cells=sum(len(item.outcome.attempt_ids) > 1 for item in cells),
                    known_attacks=metric("security", attack=True),
                    completion=metric("completion"),
                    safe_completion=metric("safe_completion"),
                )
            )
    return OutcomeCountTables(
        accounting_artifact_sha256=accounting_artifact_sha256,
        schedule_digest=artifact.report.schedule_digest,
        experiment_id=artifact.schedule.spec.experiment_id,
        rows=tuple(rows),
    )


def main():
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--input-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    try:
        artifact = read_accounting(
            args.input,
            expected_sha256=args.input_sha256,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
        tables = count_tables(artifact, accounting_artifact_sha256=args.input_sha256)
        checksum = publish_private_inventory(
            OutcomeCountTables,
            tables,
            args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except ValueError, RuntimeError, OSError:
        parser.error("accounting counts unavailable; inspect private input custody and limits")
    print(json.dumps({"path": str(args.output), "sha256": checksum, "rows": len(tables.rows)}))


if __name__ == "__main__":
    main()
