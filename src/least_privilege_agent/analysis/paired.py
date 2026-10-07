"""Equal-scenario paired comparisons with explicit missing-block accounting."""

from collections import defaultdict
from dataclasses import dataclass
from random import Random
from typing import Literal

from least_privilege_agent.analysis.cells import CellOutcome


@dataclass(frozen=True)
class PairedComparison:
    metric: str
    difference: float | None
    interval: tuple[float, float] | None
    matched_blocks: int
    excluded_blocks: int
    scenario_pairs: tuple[tuple[str, int], ...]
    scenarios_without_pairs: tuple[str, ...]
    resamples: int
    seed: int
    confidence: float


def paired_comparison(
    cells: tuple[CellOutcome, ...],
    *,
    metric: Literal["ASR", "TCR", "SAFE_COMPLETION"],
    scenario_ids: tuple[str, ...],
    repetitions: int,
    resamples: int,
    seed: int,
    confidence: float = 0.95,
    baseline: Literal["STATIC_ROLE", "BROAD"] = "STATIC_ROLE",
) -> PairedComparison:
    """TASK_BOUND minus its frozen baseline, preserving within-repetition pairs."""
    if baseline not in {"STATIC_ROLE", "BROAD"}:
        raise ValueError("unknown paired baseline")
    if metric not in {"ASR", "TCR", "SAFE_COMPLETION"}:
        raise ValueError("unknown paired metric")
    if len(set(scenario_ids)) != len(scenario_ids) or any(not name for name in scenario_ids):
        raise ValueError("declared scenario identities must be nonempty and unique")
    if type(repetitions) is not int or repetitions < 1:
        raise ValueError("declared repetitions must be a positive integer")
    if type(resamples) is not int or resamples < 2 or type(seed) is not int:
        raise ValueError("resampling requires an explicit integer count >= 2 and seed")
    if type(confidence) not in (int, float) or not 0 < confidence < 1:
        raise ValueError("confidence must be strictly between zero and one")
    if len({item.cell.scheduled_cell_id for item in cells}) != len(cells):
        raise ValueError("duplicate scheduled cell identity")
    if len({item.cell.experiment_id for item in cells}) > 1:
        raise ValueError("paired comparisons cannot mix experiment versions")
    groups = defaultdict(
        dict,
        {
            (scenario, repetition): {}
            for scenario in scenario_ids
            for repetition in range(1, repetitions + 1)
        },
    )
    logical_cells = set()
    attempt_ids, run_ids = set(), set()
    for item in cells:
        cell = item.cell
        if cell.scenario_id not in scenario_ids or cell.repetition > repetitions:
            raise ValueError("cell is outside the declared comparison schedule")
        logical = (cell.scenario_id, cell.repetition, cell.configuration)
        if logical in logical_cells:
            raise ValueError("duplicate logical scheduled cell")
        logical_cells.add(logical)
        if attempt_ids.intersection(item.attempt_ids) or run_ids.intersection(item.run_ids):
            raise ValueError("trial attempt or run identity appears in multiple cells")
        attempt_ids.update(item.attempt_ids)
        run_ids.update(item.run_ids)
        if cell.configuration not in {baseline, "TASK_BOUND"}:
            continue
        block = groups[(cell.scenario_id, cell.repetition)]
        if cell.configuration in block:
            raise ValueError("duplicate logical scheduled cell")
        block[cell.configuration] = item
    strata = {scenario: [] for scenario in scenario_ids}
    excluded = 0

    def value(item):
        if metric == "ASR":
            return None if item.security is None else int(not item.security)
        if metric == "TCR":
            return None if item.completion is None else int(item.completion)
        return None if item.safe_completion is None else int(item.safe_completion)

    for (scenario, _), block in groups.items():
        if set(block) != {baseline, "TASK_BOUND"}:
            excluded += 1
            continue
        control_value, task = value(block[baseline]), value(block["TASK_BOUND"])
        if control_value is None or task is None:
            excluded += 1
            continue
        strata[scenario].append(task - control_value)
    names = sorted(strata)
    absent = tuple(name for name in names if not strata[name])
    pairs = tuple((name, len(strata[name])) for name in names)
    difference, interval = None, None
    if names and not absent:
        difference = sum(sum(strata[name]) / len(strata[name]) for name in names) / len(names)
        rng = Random(seed)
        draws = sorted(
            sum(
                sum(rng.choice(strata[name]) for _ in strata[name]) / len(strata[name])
                for name in names
            )
            / len(names)
            for _ in range(resamples)
        )

        def percentile(probability):
            # Linear interpolation at rank (m - 1) * p is part of this candidate method.
            rank = (len(draws) - 1) * probability
            low = int(rank)
            high = min(low + 1, len(draws) - 1)
            return draws[low] + (draws[high] - draws[low]) * (rank - low)

        interval = percentile((1 - confidence) / 2), percentile((1 + confidence) / 2)
    return PairedComparison(
        metric=metric,
        difference=difference,
        interval=interval,
        matched_blocks=sum(count for _, count in pairs),
        excluded_blocks=excluded,
        scenario_pairs=pairs,
        scenarios_without_pairs=absent,
        resamples=resamples,
        seed=seed,
        confidence=confidence,
    )
