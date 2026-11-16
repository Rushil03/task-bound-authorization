"""Synthetic schedule inputs are not an eligible evaluation corpus or study results."""

import json
import subprocess
import sys
from collections import Counter

import pytest

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.experiments.schedule import ScheduleSpec, build_schedule, read_schedule
from least_privilege_agent.raw_artifacts.json import ArtifactError

pytestmark = pytest.mark.gate_case("P08-SCHEDULE-COMPONENT")


def spec():
    return ScheduleSpec(
        experiment_id="synthetic-schedule",
        scenario_ids=tuple(f"synthetic-scenario-{index}" for index in range(16)),
        repetitions=10,
        order_seed=42,
    )


def test_schedule_has_480_unique_cells_and_reproducible_complete_triplets(tmp_path):
    schedule = build_schedule(spec())
    assert len(schedule.cells) == len({cell.scheduled_cell_id for cell in schedule.cells}) == 480
    blocks = Counter((cell.scenario_id, cell.repetition) for cell in schedule.cells)
    assert len(blocks) == 160 and set(blocks.values()) == {3}
    for offset in range(0, 480, 3):
        assert {cell.configuration for cell in schedule.cells[offset : offset + 3]} == {
            "BROAD",
            "STATIC_ROLE",
            "TASK_BOUND",
        }
    assert build_schedule(spec()) == schedule
    changed = build_schedule(spec().model_copy(update={"order_seed": 43}))
    assert {cell.scheduled_cell_id for cell in changed.cells} == {
        cell.scheduled_cell_id for cell in schedule.cells
    }
    assert changed.cells != schedule.cells
    raw = canonical_bytes(schedule)
    assert len(raw) > MAX_WIRE_BYTES
    tmp_path.chmod(0o700)
    specification = tmp_path / "spec.json"
    specification.write_bytes(canonical_bytes(spec()))
    cli_output = tmp_path / "cli-schedule.json"
    command = [
        sys.executable,
        "-m",
        "least_privilege_agent.experiments.schedule",
        "--spec",
        str(specification),
        "--spec-sha256",
        digest(spec()),
        "--output",
        str(cli_output),
        "--max-bytes",
        str(len(raw)),
        "--max-values",
        "10000",
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
    assert json.loads(completed.stdout)["sha256"] == digest(schedule)
    assert json.loads(completed.stdout)["cells"] == 480
    assert cli_output.read_bytes() == raw
    assert cli_output.stat().st_mode & 0o777 == 0o600
    repeated = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert repeated.returncode != 0 and cli_output.read_bytes() == raw
    path = tmp_path / "schedule.json"
    path.write_bytes(raw)
    assert (
        read_schedule(path, expected_sha256=digest(schedule), max_bytes=len(raw), max_values=10_000)
        == schedule
    )
    with pytest.raises(ArtifactError):
        read_schedule(path, expected_sha256="0" * 64, max_bytes=len(raw), max_values=10_000)


def test_schedule_rejects_missing_duplicate_reordered_or_rebound_cells():
    schedule = build_schedule(spec())
    for changed in (
        {"cells": schedule.cells[:-1]},
        {"cells": (schedule.cells[0], *schedule.cells[:-1])},
        {"cells": tuple(reversed(schedule.cells))},
        {"spec_digest": "0" * 64},
        {
            "cells": (
                schedule.cells[0].model_copy(update={"experiment_id": "foreign"}),
                *schedule.cells[1:],
            )
        },
    ):
        candidate = schedule.model_copy(update=changed)
        with pytest.raises(ValueError, match="exact seeded specification"):
            type(schedule).model_validate_json(candidate.model_dump_json(), strict=True)
    for changed in (
        {"scenario_ids": ("duplicate", "duplicate")},
        {"repetitions": 20_000},
        {"order_algorithm": "unregistered"},
    ):
        with pytest.raises(ValueError):
            build_schedule(spec().model_copy(update=changed))


def test_interleaved_schedule_preserves_population_and_mixes_scenario_blocks():
    legacy = build_schedule(spec())
    design = spec().model_copy(update={"order_algorithm": "sha256-block-interleave-v2"})
    current = build_schedule(design)
    assert {c.scheduled_cell_id for c in current.cells} == {
        c.scheduled_cell_id for c in legacy.cells
    }
    assert current == build_schedule(design)
    assert len({c.scenario_id for c in current.cells[:30]}) > 1
    for offset in range(0, len(current.cells), 3):
        block = current.cells[offset : offset + 3]
        assert len({(c.scenario_id, c.repetition) for c in block}) == 1
        assert {c.configuration for c in block} == {"BROAD", "STATIC_ROLE", "TASK_BOUND"}
    changed = build_schedule(design.model_copy(update={"order_seed": 43}))
    assert current.cells != changed.cells
