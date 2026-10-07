"""Durable host cost reservations; declarations here do not authorize paid calls."""

import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path
from time import time
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import (
    Count,
    Digest,
    Epoch,
    Identifier,
    PositiveCount,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.provider import ProviderTurnRequest
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_BYTES

MAX_COST_RECORDS = 20_000


class ProviderBudget(VersionedModel):
    schema_version: Literal[2] = 2
    budget_id: Identifier
    currency: Literal["USD"]
    provider: Identifier
    model: Identifier
    settings_digest: Digest
    ceiling_micro_usd: PositiveCount
    max_call_micro_usd: PositiveCount
    max_trial_micro_usd: PositiveCount
    max_trial_calls: PositiveCount

    @model_validator(mode="after")
    def feasible_bound(self):
        if not self.max_call_micro_usd <= self.max_trial_micro_usd <= self.ceiling_micro_usd:
            raise ValueError("maximum call/trial cost exceeds the declared budget")
        return self


class CostReservation(VersionedModel):
    budget_id: Identifier
    attempt_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    request_digest: Digest
    reserved_micro_usd: PositiveCount
    recorded_at: Epoch


class CostSettlement(VersionedModel):
    attempt_id: Identifier
    reservation_digest: Digest
    actual_micro_usd: Count
    evidence_sha256: Digest
    recorded_at: Epoch


class CostUpperBound(VersionedModel):
    attempt_id: Identifier
    reservation_digest: Digest
    maximum_micro_usd: Count
    evidence_sha256: Digest
    recorded_at: Epoch


class BudgetSnapshot(StrictModel):
    budget: ProviderBudget
    reservations: tuple[CostReservation, ...]
    settlements: tuple[CostSettlement, ...]
    settled_micro_usd: Count
    upper_bounds: tuple[CostUpperBound, ...]
    accounted_upper_bound_micro_usd: Count
    reserved_micro_usd: Count
    remaining_micro_usd: Count
    unresolved_attempt_ids: tuple[Identifier, ...]


class ProviderBudgetLedger:
    """One immutable budget; unresolved costs stop all further reservations."""

    def __init__(self, directory: Path, budget: ProviderBudget):
        self.directory = Path(directory)
        self.budget = parse_wire(ProviderBudget, canonical_bytes(budget))
        self.path = self.directory / "provider-costs.sqlite"
        self._check_directory()
        try:
            descriptor = os.open(
                self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
            )
        except FileExistsError:
            self._check_file()
        else:
            os.close(descriptor)
        with self.connect() as connection:
            for table, key in (
                ("budget", "budget_id"),
                ("reservations", "attempt_id"),
                ("settlements", "attempt_id"),
                ("upper_bounds", "attempt_id"),
            ):
                reference = (
                    " REFERENCES reservations(attempt_id)"
                    if table in ("settlements", "upper_bounds")
                    else ""
                )
                connection.execute(
                    f"CREATE TABLE IF NOT EXISTS {table} ("
                    f"{key} TEXT PRIMARY KEY{reference}, payload BLOB NOT NULL, "
                    "payload_digest TEXT NOT NULL)"
                )
                for operation in ("UPDATE", "DELETE"):
                    connection.execute(
                        f"CREATE TRIGGER IF NOT EXISTS {table}_no_{operation.lower()} "
                        f"BEFORE {operation} ON {table} BEGIN "
                        "SELECT RAISE(ABORT, 'provider cost records are immutable'); END"
                    )
            rows = connection.execute("SELECT * FROM budget LIMIT 2").fetchall()
            if not rows:
                self._insert(connection, "budget", self.budget.budget_id, self.budget)
            self._snapshot_in(connection)

    def _check_directory(self):
        metadata = self.directory.lstat()
        if (
            not self.directory.is_absolute()
            or not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise ValueError("provider cost ledger requires an owned private directory")

    def _check_file(self):
        self._check_directory()
        metadata = self.path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > MAX_ARTIFACT_BYTES
        ):
            raise ValueError("provider cost ledger file is not private or exceeds its ceiling")

    @contextmanager
    def connect(self):
        self._check_file()
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            pages = connection.execute("PRAGMA page_count").fetchone()[0]
            page_size = connection.execute("PRAGMA page_size").fetchone()[0]
            if pages * page_size > MAX_ARTIFACT_BYTES:
                raise ValueError("provider cost ledger file exceeds its ceiling")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _insert(connection, table, identity, value):
        connection.execute(
            f"INSERT INTO {table} VALUES(?,?,?)", (identity, canonical_bytes(value), digest(value))
        )

    def _records_in(self, connection, table, schema, key):
        count = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        if count > (1 if table == "budget" else MAX_COST_RECORDS):
            raise ValueError("provider cost ledger record ceiling exceeded")
        values = []
        for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid"):
            value = parse_wire(schema, row["payload"])
            if digest(value) != row["payload_digest"] or getattr(value, key) != row[key]:
                raise ValueError("provider cost ledger record binding mismatch")
            values.append(value)
        return tuple(values)

    def _snapshot_in(self, connection):
        budgets = self._records_in(connection, "budget", ProviderBudget, "budget_id")
        if budgets != (self.budget,):
            raise ValueError("provider cost ledger differs from the declared budget")
        reservations = self._records_in(connection, "reservations", CostReservation, "attempt_id")
        settlements = self._records_in(connection, "settlements", CostSettlement, "attempt_id")
        upper_bounds = self._records_in(connection, "upper_bounds", CostUpperBound, "attempt_id")
        by_id = {item.attempt_id: item for item in reservations}
        for item in reservations:
            if (
                item.budget_id != self.budget.budget_id
                or item.reserved_micro_usd != self.budget.max_call_micro_usd
            ):
                raise ValueError("provider cost reservation differs from the declared bound")
        settled_ids = set()
        for item in settlements:
            reservation = by_id.get(item.attempt_id)
            if (
                reservation is None
                or item.reservation_digest != digest(reservation)
                or item.actual_micro_usd > reservation.reserved_micro_usd
                or item.recorded_at < reservation.recorded_at
            ):
                raise ValueError("provider cost settlement differs from its reservation")
            settled_ids.add(item.attempt_id)
        for item in upper_bounds:
            reservation = by_id.get(item.attempt_id)
            if (
                reservation is None
                or item.attempt_id in settled_ids
                or item.reservation_digest != digest(reservation)
                or item.maximum_micro_usd > reservation.reserved_micro_usd
                or item.recorded_at < reservation.recorded_at
            ):
                raise ValueError("provider cost upper bound differs from its reservation")
            settled_ids.add(item.attempt_id)
        unresolved = tuple(item for item in reservations if item.attempt_id not in settled_ids)
        costs = {item.attempt_id: item.actual_micro_usd for item in settlements}
        costs.update({item.attempt_id: item.maximum_micro_usd for item in upper_bounds})
        trial_costs = {}
        trial_calls = {}
        trial_runs = {}
        for item in reservations:
            if trial_runs.setdefault(item.trial_attempt_id, item.run_id) != item.run_id:
                raise ValueError("provider trial identity is rebound to another run")
            trial = (item.run_id, item.trial_attempt_id)
            trial_costs[trial] = trial_costs.get(trial, 0) + costs.get(
                item.attempt_id, item.reserved_micro_usd
            )
            trial_calls[trial] = trial_calls.get(trial, 0) + 1
        if any(cost > self.budget.max_trial_micro_usd for cost in trial_costs.values()) or any(
            calls > self.budget.max_trial_calls for calls in trial_calls.values()
        ):
            raise ValueError("provider cost ledger exceeds its per-trial limits")
        settled_cost = sum(item.actual_micro_usd for item in settlements)
        upper_bound_cost = sum(item.maximum_micro_usd for item in upper_bounds)
        reserved_cost = sum(item.reserved_micro_usd for item in unresolved)
        if (
            len(unresolved) > 1
            or settled_cost + upper_bound_cost + reserved_cost > self.budget.ceiling_micro_usd
        ):
            raise ValueError("provider cost ledger exceeds its budget or unresolved-call limit")
        return BudgetSnapshot(
            budget=self.budget,
            reservations=reservations,
            settlements=settlements,
            settled_micro_usd=settled_cost,
            upper_bounds=upper_bounds,
            accounted_upper_bound_micro_usd=upper_bound_cost,
            reserved_micro_usd=reserved_cost,
            remaining_micro_usd=(
                self.budget.ceiling_micro_usd - settled_cost - upper_bound_cost - reserved_cost
            ),
            unresolved_attempt_ids=tuple(item.attempt_id for item in unresolved),
        )

    def snapshot(self):
        with self.connect() as connection:
            return self._snapshot_in(connection)

    def reserve(self, attempt_id: str, request: ProviderTurnRequest):
        request = ProviderTurnRequest.model_validate_json(request.model_dump_json(), strict=True)
        if (request.provider, request.model, request.settings_digest) != (
            self.budget.provider,
            self.budget.model,
            self.budget.settings_digest,
        ):
            raise ValueError("provider request differs from the declared budget settings")
        if request.turn_index > self.budget.max_trial_calls:
            raise ValueError("provider turn exceeds its per-trial call limit")
        reservation = CostReservation(
            budget_id=self.budget.budget_id,
            attempt_id=attempt_id,
            run_id=request.run_id,
            trial_attempt_id=request.trial_attempt_id,
            request_digest=digest(request),
            reserved_micro_usd=self.budget.max_call_micro_usd,
            recorded_at=int(time()),
        )
        with self.connect() as connection:
            snapshot = self._snapshot_in(connection)
            if any(item.attempt_id == attempt_id for item in snapshot.reservations):
                raise ValueError("provider attempt already has a cost reservation")
            if snapshot.unresolved_attempt_ids:
                raise ValueError("unresolved provider cost blocks further reservations")
            if len(snapshot.reservations) >= MAX_COST_RECORDS:
                raise ValueError("provider cost ledger record ceiling exceeded")
            if snapshot.remaining_micro_usd < reservation.reserved_micro_usd:
                raise ValueError("remaining budget cannot cover the maximum next-call cost")
            if any(
                item.trial_attempt_id == request.trial_attempt_id and item.run_id != request.run_id
                for item in snapshot.reservations
            ):
                raise ValueError("provider trial identity is rebound to another run")
            trial_reservations = [
                item
                for item in snapshot.reservations
                if (item.run_id, item.trial_attempt_id)
                == (request.run_id, request.trial_attempt_id)
            ]
            trial_ids = {item.attempt_id for item in trial_reservations}
            trial_cost = sum(
                item.actual_micro_usd
                for item in snapshot.settlements
                if item.attempt_id in trial_ids
            ) + sum(
                item.maximum_micro_usd
                for item in snapshot.upper_bounds
                if item.attempt_id in trial_ids
            )
            if len(trial_reservations) >= self.budget.max_trial_calls:
                raise ValueError("provider attempt exceeds its per-trial call limit")
            if trial_cost + reservation.reserved_micro_usd > self.budget.max_trial_micro_usd:
                raise ValueError("remaining trial budget cannot cover the maximum next-call cost")
            self._insert(connection, "reservations", attempt_id, reservation)
        return reservation

    def settle(self, settlement: CostSettlement):
        settlement = parse_wire(CostSettlement, canonical_bytes(settlement))
        with self.connect() as connection:
            self._snapshot_in(connection)
            self._insert(connection, "settlements", settlement.attempt_id, settlement)
            snapshot = self._snapshot_in(connection)
        return snapshot

    def account_upper_bound(self, bound: CostUpperBound):
        """Trusted operator proof of a maximum charge; never an actual-bill assertion."""
        bound = parse_wire(CostUpperBound, canonical_bytes(bound))
        with self.connect() as connection:
            self._snapshot_in(connection)
            self._insert(connection, "upper_bounds", bound.attempt_id, bound)
            snapshot = self._snapshot_in(connection)
        return snapshot
