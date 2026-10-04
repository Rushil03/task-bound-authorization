"""Private reproducible accounting artifacts, not proof of oracle provenance."""

import os
from pathlib import Path
from typing import Annotated

from pydantic import Field, model_validator

from least_privilege_agent.analysis.cells import AttemptOutcome
from least_privilege_agent.contracts.base import VersionedModel
from least_privilege_agent.experiments.accounting import (
    OutcomeAccounting,
    UnstartedCell,
    account_outcomes,
)
from least_privilege_agent.experiments.schedule import MAX_SCHEDULE_CELLS, EvaluationSchedule
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class AccountingArtifact(VersionedModel):
    schedule: EvaluationSchedule
    attempts: tuple[AttemptOutcome, ...] = Field(max_length=MAX_SCHEDULE_CELLS)
    unstarted: tuple[UnstartedCell, ...] = Field(max_length=MAX_SCHEDULE_CELLS)
    max_attempts: Annotated[int, Field(ge=1, le=MAX_SCHEDULE_CELLS)]
    report: OutcomeAccounting

    @model_validator(mode="after")
    def exact_reconciliation(self):
        expected = account_outcomes(
            self.schedule, self.attempts, self.unstarted, max_attempts=self.max_attempts
        )
        if self.report != expected:
            raise ValueError("report differs from retained schedule and classified outcomes")
        return self


def export_accounting(
    schedule: EvaluationSchedule,
    attempts: tuple[AttemptOutcome, ...],
    unstarted: tuple[UnstartedCell, ...],
    output: Path,
    *,
    max_attempts: int,
    max_bytes: int,
    max_values: int,
) -> str:
    """Calculate and publish once; the caller remains responsible for oracle provenance."""
    report = account_outcomes(schedule, attempts, unstarted, max_attempts=max_attempts)
    artifact = AccountingArtifact(
        schedule=schedule,
        attempts=attempts,
        unstarted=unstarted,
        max_attempts=max_attempts,
        report=report,
    )
    return publish_private_inventory(
        AccountingArtifact, artifact, output, max_bytes=max_bytes, max_values=max_values
    )


def read_accounting(
    path: Path, *, expected_sha256: str, max_bytes: int, max_values: int
) -> AccountingArtifact:
    """Verify custody checksum, private regular file and exact reproducible accounting."""
    return read_json_artifact(
        AccountingArtifact,
        path,
        expected_sha256=expected_sha256,
        max_bytes=max_bytes,
        max_values=max_values,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
