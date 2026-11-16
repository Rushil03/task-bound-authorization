"""Reproducible three-mode schedules; generation is not evaluation authorization."""

from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import (
    Count,
    Digest,
    Identifier,
    PositiveCount,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ScheduledCell
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.raw_artifacts.json import read_json_artifact

MAX_SCHEDULE_CELLS = 20_000
CONFIGURATIONS = ("BROAD", "STATIC_ROLE", "TASK_BOUND")


class ScheduleSpec(VersionedModel):
    experiment_id: Identifier
    scenario_ids: tuple[Identifier, ...] = Field(min_length=1, max_length=128)
    repetitions: PositiveCount
    order_seed: Count
    order_algorithm: Literal["sha256-sort-v1", "sha256-block-interleave-v2"] = "sha256-sort-v1"

    @model_validator(mode="after")
    def bounded_unique_scenarios(self):
        if len(set(self.scenario_ids)) != len(self.scenario_ids):
            raise ValueError("schedule scenario identities must be unique")
        if len(self.scenario_ids) * self.repetitions * len(CONFIGURATIONS) > MAX_SCHEDULE_CELLS:
            raise ValueError("schedule cell ceiling exceeded")
        return self


def _cells(spec):
    spec = ScheduleSpec.model_validate_json(spec.model_dump_json(), strict=True)
    result = []
    for scenario in spec.scenario_ids:
        for repetition in range(1, spec.repetitions + 1):
            block = {
                "experiment_id": spec.experiment_id,
                "scenario_id": scenario,
                "repetition": repetition,
            }
            # Canonical hash ordering fixes the permutation independently of Python's PRNG.
            modes = sorted(
                CONFIGURATIONS,
                key=lambda mode: (
                    digest(
                        {
                            **block,
                            "configuration": mode,
                            "seed": spec.order_seed,
                            "algorithm": spec.order_algorithm,
                        }
                    ),
                    mode,
                ),
            )
            for mode in modes:
                identity = {**block, "configuration": mode}
                result.append(
                    ScheduledCell(scheduled_cell_id="cell-" + digest(identity), **identity)
                )
    if spec.order_algorithm == "sha256-block-interleave-v2":
        blocks = {}
        for cell in result:
            blocks.setdefault((cell.scenario_id, cell.repetition), []).append(cell)
        ordered = sorted(
            blocks,
            key=lambda key: digest(
                {
                    "experiment_id": spec.experiment_id,
                    "scenario_id": key[0],
                    "repetition": key[1],
                    "seed": spec.order_seed,
                    "algorithm": spec.order_algorithm,
                }
            ),
        )
        result = [cell for key in ordered for cell in blocks[key]]
    return tuple(result)


class EvaluationSchedule(VersionedModel):
    spec: ScheduleSpec
    spec_digest: Digest
    cells: tuple[ScheduledCell, ...] = Field(min_length=1, max_length=MAX_SCHEDULE_CELLS)

    @model_validator(mode="after")
    def exact_seeded_schedule(self):
        if self.spec_digest != digest(self.spec) or self.cells != _cells(self.spec):
            raise ValueError("schedule differs from its exact seeded specification")
        return self


def build_schedule(spec: ScheduleSpec):
    spec = ScheduleSpec.model_validate_json(spec.model_dump_json(), strict=True)
    return EvaluationSchedule(spec=spec, spec_digest=digest(spec), cells=_cells(spec))


def read_schedule(path: Path, *, expected_sha256: str, max_bytes: int, max_values: int):
    """Aggregate schedule input requires trusted checksum and caller-supplied limits."""
    return read_json_artifact(
        EvaluationSchedule,
        path,
        expected_sha256=expected_sha256,
        max_bytes=max_bytes,
        max_values=max_values,
    )


def main():
    import argparse
    import json

    from least_privilege_agent.contracts.base import MAX_WIRE_BYTES
    from least_privilege_agent.harness.request_inventory import publish_private_inventory

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--spec-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    try:
        spec = read_json_artifact(
            ScheduleSpec,
            args.spec,
            expected_sha256=args.spec_sha256,
            max_bytes=MAX_WIRE_BYTES,
            max_values=1000,
        )
        schedule = build_schedule(spec)
        checksum = publish_private_inventory(
            EvaluationSchedule,
            schedule,
            args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except ValueError, RuntimeError, OSError:
        parser.exit(
            1,
            "schedule failed; verify specification, checksum and private output limits\n",
        )
    print(
        json.dumps(
            {
                "path": str(args.output),
                "sha256": checksum,
                "spec_digest": schedule.spec_digest,
                "cells": len(schedule.cells),
            }
        )
    )


if __name__ == "__main__":
    main()
