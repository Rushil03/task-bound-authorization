"""Private append-only provider turn custody; this module performs no provider calls."""

import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

from pydantic import model_validator

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Digest,
    Epoch,
    Identifier,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.conversation_input import (
    ActivePreparedConversation,
    PreparedConversationInput,
    load_active_prepared_conversation,
)
from least_privilege_agent.harness.provider import ProviderTurnRequest, ProviderTurnResult
from least_privilege_agent.harness.provider_evidence import (
    ProviderContinuationVerification,
    ProviderDispatchClaim,
)
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_BYTES

MAX_PROVIDER_TURNS = 20_000
MAX_PROVIDER_LEDGER_DB_BYTES = MAX_ARTIFACT_BYTES + 1_048_576


class ProviderTurnIntent(VersionedModel):
    attempt_id: Identifier
    request: ProviderTurnRequest
    request_digest: Digest
    prepared_input_digest: Digest
    prepared_input: PreparedConversationInput | None
    recorded_at: Epoch
    continuation_verification: ProviderContinuationVerification | None = None

    @model_validator(mode="after")
    def binds_request(self):
        if digest(self.request) != self.request_digest:
            raise ValueError("provider turn intent digest mismatch")
        if self.request.turn_index == 1:
            if self.continuation_verification is not None:
                raise ValueError("first provider intent cannot carry continuation evidence")
            if self.prepared_input is None:
                raise ValueError("first provider turn lacks its retained input anchor")
            prepared = PreparedConversationInput.model_validate_json(
                self.prepared_input.model_dump_json(), strict=True
            )
            if digest(prepared) != self.prepared_input_digest:
                raise ValueError("first provider turn input anchor digest mismatch")
            run = prepared.registered_run
            if (
                self.request.conversation_id != prepared.conversation_id
                or self.request.run_id != run.run_id
                or self.request.trial_attempt_id != run.trial_attempt_id
                or self.request.messages[0].role != "user"
                or self.request.messages[0].content != prepared.initial_input.prompt
                or canonical_bytes(self.request.tool_catalog)
                != canonical_bytes(prepared.initial_input.tool_catalog)
            ):
                raise ValueError("first provider turn differs from retained conversation input")
        elif self.prepared_input is not None:
            raise ValueError("only the first provider intent carries the input anchor")
        return self


class ProviderTurnOutcome(VersionedModel):
    attempt_id: Identifier
    result: ProviderTurnResult
    result_digest: Digest
    recorded_at: Epoch

    @model_validator(mode="after")
    def binds_result(self):
        if digest(self.result) != self.result_digest:
            raise ValueError("provider turn outcome digest mismatch")
        return self


class ProviderTurnHistory(StrictModel):
    intents: tuple[ProviderTurnIntent, ...]
    outcomes: tuple[ProviderTurnOutcome, ...]
    dispatch_claims: tuple[ProviderDispatchClaim, ...] = ()

    @model_validator(mode="after")
    def consistent_history(self):
        by_attempt = {item.attempt_id: item for item in self.intents}
        if len(by_attempt) != len(self.intents):
            raise ValueError("duplicate provider attempt identity")
        outcomes = {item.attempt_id: item for item in self.outcomes}
        if len(outcomes) != len(self.outcomes) or not set(outcomes).issubset(by_attempt):
            raise ValueError("provider outcome lacks one unique attempt")
        claims = {item.attempt_id: item for item in self.dispatch_claims}
        if len(claims) != len(self.dispatch_claims) or not set(claims).issubset(by_attempt):
            raise ValueError("provider dispatch claim lacks one unique attempt")
        if any(
            claim.request_digest != by_attempt[key].request_digest for key, claim in claims.items()
        ):
            raise ValueError("provider dispatch claim differs from retained intent")
        timelines: dict[str, list[ProviderTurnIntent]] = {}
        for intent in self.intents:
            timelines.setdefault(intent.request.conversation_id, []).append(intent)
        for conversation_id, turns in timelines.items():
            turns.sort(key=lambda item: item.request.turn_index)
            previous = None
            for intent in turns:
                request = intent.request
                outcome = outcomes.get(intent.attempt_id)
                if request.conversation_id != conversation_id:
                    raise ValueError("provider conversation identity changed")
                if previous is None:
                    if request.turn_index != 1:
                        raise ValueError("provider conversation must start at turn one")
                    if intent.prepared_input is None:
                        raise ValueError("provider conversation lacks retained input custody")
                else:
                    prior_intent, prior_outcome = previous
                    prior_request = prior_intent.request
                    if (
                        prior_outcome is None
                        or request.turn_index != prior_request.turn_index + 1
                        or intent.recorded_at < prior_outcome.recorded_at
                        or request.run_id != prior_request.run_id
                        or request.trial_attempt_id != prior_request.trial_attempt_id
                        or request.provider != prior_request.provider
                        or request.model != prior_request.model
                        or request.settings_digest != prior_request.settings_digest
                        or intent.prepared_input_digest != prior_intent.prepared_input_digest
                    ):
                        raise ValueError("provider continuation lacks a completed tool-call turn")
                    prior_result = prior_outcome.result
                    if prior_result.stop_reason != "tool_calls":
                        raise ValueError("provider continuation follows a terminal turn")
                    assistant = prior_result.assistant_message
                    assert assistant is not None
                    expected_prefix = (*prior_request.messages, assistant)
                    if request.messages[: len(expected_prefix)] != expected_prefix:
                        raise ValueError("provider continuation rewrote prior conversation history")
                    tool_results = request.messages[len(expected_prefix) :]
                    expected_ids = {call.call_id for call in assistant.tool_calls}
                    if (
                        len(tool_results) != len(expected_ids)
                        or any(message.role != "tool" for message in tool_results)
                        or {message.tool_call_id for message in tool_results} != expected_ids
                    ):
                        raise ValueError("provider continuation lacks exact tool results")
                    verification = intent.continuation_verification
                    if verification is None:
                        raise ValueError("provider continuation lacks retained result verification")
                    if (
                        verification.conversation_id != request.conversation_id
                        or verification.run_id != request.run_id
                        or verification.trial_attempt_id != request.trial_attempt_id
                        or verification.prior_provider_attempt_id != prior_intent.attempt_id
                        or verification.continuation_request_digest != intent.request_digest
                        or {item.provider_call_id for item in verification.result_bindings}
                        != expected_ids
                    ):
                        raise ValueError("provider continuation proof differs from retained turns")
                    messages_by_call = {message.tool_call_id: message for message in tool_results}
                    if any(
                        item.tool_message_digest != digest(messages_by_call[item.provider_call_id])
                        for item in verification.result_bindings
                    ):
                        raise ValueError("provider continuation proof differs from tool messages")
                if outcome is not None:
                    result = outcome.result
                    if (
                        outcome.attempt_id != intent.attempt_id
                        or result.request_digest != intent.request_digest
                        or result.provider != request.provider
                        or result.model != request.model
                        or result.settings_digest != request.settings_digest
                        or outcome.recorded_at < intent.recorded_at
                    ):
                        raise ValueError("provider outcome differs from its submitted intent")
                previous = (intent, outcome)
        return self


class ActiveProviderConversation(StrictModel):
    preflight: ActivePreparedConversation
    history: ProviderTurnHistory

    @model_validator(mode="after")
    def binds_history_to_prepared_input(self):
        prepared = self.preflight.prepared
        intents = self.history.intents
        if any(intent.request.conversation_id != prepared.conversation_id for intent in intents):
            raise ValueError("provider history contains a different conversation")
        for index, intent in enumerate(intents):
            if (
                intent.request.run_id != prepared.registered_run.run_id
                or intent.request.trial_attempt_id != prepared.registered_run.trial_attempt_id
                or intent.prepared_input_digest != digest(prepared)
            ):
                raise ValueError("provider history differs from the active prepared input")
            if index == 0 and intent.prepared_input != prepared:
                raise ValueError("first provider intent differs from the anchored prepared input")
        return self


class ProviderTurnLedger:
    """Retain immutable provider requests before dispatch and results after observation."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self._check_directory()
        self.path = self.directory / "provider-turns.sqlite"
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            self._check_file()
        else:
            os.close(fd)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS intents (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    attempt_id TEXT NOT NULL UNIQUE,
                    conversation_id TEXT NOT NULL,
                    turn_index INTEGER NOT NULL,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL,
                    UNIQUE(conversation_id, turn_index)
                );
                CREATE TABLE IF NOT EXISTS outcomes (
                    attempt_id TEXT PRIMARY KEY REFERENCES intents(attempt_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dispatch_claims (
                    attempt_id TEXT PRIMARY KEY REFERENCES intents(attempt_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS outcomes_require_dispatch_claim
                    BEFORE INSERT ON outcomes
                    WHEN NOT EXISTS (
                        SELECT 1 FROM dispatch_claims
                        WHERE attempt_id=NEW.attempt_id
                    )
                    BEGIN
                        SELECT RAISE(ABORT, 'provider outcome lacks a durable dispatch claim');
                    END;
                CREATE TRIGGER IF NOT EXISTS intents_no_update BEFORE UPDATE ON intents
                    BEGIN SELECT RAISE(ABORT, 'provider turn intents are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS intents_no_delete BEFORE DELETE ON intents
                    BEGIN SELECT RAISE(ABORT, 'provider turn intents are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS outcomes_no_update BEFORE UPDATE ON outcomes
                    BEGIN SELECT RAISE(ABORT, 'provider turn outcomes are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS outcomes_no_delete BEFORE DELETE ON outcomes
                    BEGIN SELECT RAISE(ABORT, 'provider turn outcomes are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS dispatch_claims_no_update
                    BEFORE UPDATE ON dispatch_claims
                    BEGIN SELECT RAISE(ABORT, 'provider dispatch claims are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS dispatch_claims_no_delete
                    BEFORE DELETE ON dispatch_claims
                    BEGIN SELECT RAISE(ABORT, 'provider dispatch claims are immutable'); END;
            """)

    def _check_directory(self):
        try:
            metadata = self.directory.lstat()
        except OSError as error:
            raise ValueError("provider ledger needs an existing private directory") from error
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise ValueError("provider ledger directory is not private and owned")

    def _check_file(self):
        self._check_directory()
        metadata = self.path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError("provider ledger database is not private and owned")

    @contextmanager
    def connect(self):
        self._check_file()
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def verified_history(self):
        self._check_file()
        if self.path.stat().st_size > MAX_PROVIDER_LEDGER_DB_BYTES:
            raise ValueError("provider ledger exceeds retained byte ceiling")
        with self.connect() as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            count, total_bytes = connection.execute(
                "SELECT (SELECT count(*) FROM intents)+(SELECT count(*) FROM outcomes)+"
                "(SELECT count(*) FROM dispatch_claims), "
                "COALESCE((SELECT sum(length(payload)) FROM intents),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM outcomes),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM dispatch_claims),0)"
            ).fetchone()
            if (
                type(count) is not int
                or count > MAX_PROVIDER_TURNS
                or type(total_bytes) is not int
                or total_bytes > MAX_ARTIFACT_BYTES
            ):
                raise ValueError("provider ledger exceeds retained row or byte ceiling")
            values = []
            for table, schema in (
                ("intents", ProviderTurnIntent),
                ("outcomes", ProviderTurnOutcome),
                ("dispatch_claims", ProviderDispatchClaim),
            ):
                rows = connection.execute(
                    f"SELECT payload,payload_digest FROM {table} ORDER BY rowid"
                )
                records = []
                for row in rows:
                    if len(row["payload"]) > MAX_WIRE_BYTES:
                        raise ValueError("provider turn record exceeds wire ceiling")
                    record = parse_wire(schema, row["payload"])
                    if digest(record) != row["payload_digest"]:
                        raise ValueError("provider turn ledger digest mismatch")
                    records.append(record)
                values.append(tuple(records))
            history = ProviderTurnHistory(
                intents=values[0], outcomes=values[1], dispatch_claims=values[2]
            )
            if not {item.attempt_id for item in history.outcomes}.issubset(
                {item.attempt_id for item in history.dispatch_claims}
            ):
                raise ValueError("provider outcome lacks a durable dispatch claim")
            return history

    def load_active_conversation(self, control, run_id, *, supervisor_locked=False):
        """Bind persisted turns to the exact prepared input and current run snapshot."""
        if supervisor_locked:
            from least_privilege_agent.harness.conversation_input import (
                load_active_prepared_conversation_locked,
            )

            preflight = load_active_prepared_conversation_locked(control, run_id)
        else:
            preflight = load_active_prepared_conversation(control, run_id)
        verified = self.verified_history()
        registered_run = preflight.prepared.registered_run
        if any(
            intent.request.run_id == registered_run.run_id
            and (
                intent.request.trial_attempt_id != registered_run.trial_attempt_id
                or intent.request.conversation_id != preflight.prepared.conversation_id
            )
            for intent in verified.intents
        ):
            raise ValueError("provider ledger contains conflicting history for the active run")
        selected_intents = tuple(
            intent
            for intent in verified.intents
            if intent.request.conversation_id == preflight.prepared.conversation_id
        )
        selected_attempts = {intent.attempt_id for intent in selected_intents}
        selected_outcomes = tuple(
            outcome for outcome in verified.outcomes if outcome.attempt_id in selected_attempts
        )
        selected_claims = tuple(
            claim for claim in verified.dispatch_claims if claim.attempt_id in selected_attempts
        )
        history = ProviderTurnHistory(
            intents=selected_intents,
            outcomes=selected_outcomes,
            dispatch_claims=selected_claims,
        )
        return ActiveProviderConversation(preflight=preflight, history=history)

    @staticmethod
    def _check_database_size(connection):
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        if (
            type(page_size) is not int
            or type(page_count) is not int
            or page_size * page_count > MAX_PROVIDER_LEDGER_DB_BYTES
        ):
            raise ValueError("provider turn ledger exceeds physical database ceiling")

    def append_active_initial_intent(
        self,
        control,
        run_id,
        *,
        provider,
        model,
        settings_digest,
        attempt_id,
        recorded_at,
    ):
        """Persist turn one derived only from the currently anchored active input."""
        from least_privilege_agent.harness.provider import initial_provider_request

        active = self.load_active_conversation(control, run_id)
        if active.history.intents:
            raise ValueError("provider conversation already has a retained turn")
        prepared = active.preflight.prepared
        request = initial_provider_request(
            prepared,
            provider=provider,
            model=model,
            settings_digest=settings_digest,
        )
        intent = ProviderTurnIntent(
            attempt_id=attempt_id,
            request=request,
            request_digest=digest(request),
            prepared_input_digest=digest(prepared),
            prepared_input=prepared,
            recorded_at=recorded_at,
        )
        self._append_intent(intent)
        return intent

    def append_continuation_from_host_results(
        self,
        control,
        run_id,
        inventory,
        host_ledger,
        *,
        attempt_id,
        recorded_at,
        business=None,
    ):
        """Persist a continuation; admission denials require a fresh locked gateway cut."""
        from least_privilege_agent.contracts.protocol import ActionResponse
        from least_privilege_agent.harness.command_inventory import collect_host_run_commands_locked
        from least_privilege_agent.harness.continuation_snapshot import (
            load_continuation_snapshot,
            verify_snapshot_time,
        )
        from least_privilege_agent.harness.provider_results import (
            continuation_from_host_results,
            verify_provider_continuation,
        )
        from least_privilege_agent.harness.submissions import supervisor_lock

        with supervisor_lock(control):
            active = self.load_active_conversation(control, run_id, supervisor_locked=True)
            continuation = continuation_from_host_results(active, inventory, host_ledger)
            prior = max(active.history.intents, key=lambda i: i.request.turn_index)
            messages = continuation.messages[len(prior.request.messages) + 1 :]
            denied = any(
                ActionResponse.model_validate_json(m.content, strict=True).status == "denied"
                for m in messages
            )
            if denied:
                if business is None:
                    raise ValueError("denied continuation requires a current gateway snapshot")
                current = collect_host_run_commands_locked(control, business, host_ledger, run_id)
                if current != inventory:
                    raise ValueError("denied continuation gateway snapshot is stale")
                verify_snapshot_time(
                    load_continuation_snapshot(host_ledger.directory, digest(inventory)),
                    recorded_at,
                )
            verification = verify_provider_continuation(
                active, continuation, inventory, host_ledger
            )
            intent = ProviderTurnIntent(
                attempt_id=attempt_id,
                request=continuation,
                request_digest=digest(continuation),
                prepared_input_digest=digest(active.preflight.prepared),
                prepared_input=None,
                recorded_at=recorded_at,
                continuation_verification=verification,
            )
            self._append_intent(intent)
            return intent, verification

    def _append_intent(self, intent: ProviderTurnIntent):
        intent = parse_wire(ProviderTurnIntent, canonical_bytes(intent))
        raw = canonical_bytes(intent)
        if len(raw) > MAX_WIRE_BYTES:
            raise ValueError("provider turn intent exceeds wire ceiling")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            prior = connection.execute(
                "SELECT payload FROM intents WHERE conversation_id=? ORDER BY turn_index",
                (intent.request.conversation_id,),
            ).fetchall()
            outcomes = connection.execute(
                "SELECT o.payload FROM outcomes o JOIN intents i USING(attempt_id) "
                "WHERE i.conversation_id=? ORDER BY i.turn_index",
                (intent.request.conversation_id,),
            ).fetchall()
            claims = connection.execute(
                "SELECT c.payload FROM dispatch_claims c JOIN intents i USING(attempt_id) "
                "WHERE i.conversation_id=? ORDER BY i.turn_index",
                (intent.request.conversation_id,),
            ).fetchall()
            existing = ProviderTurnHistory(
                intents=tuple(parse_wire(ProviderTurnIntent, row[0]) for row in prior),
                outcomes=tuple(parse_wire(ProviderTurnOutcome, row[0]) for row in outcomes),
                dispatch_claims=tuple(parse_wire(ProviderDispatchClaim, row[0]) for row in claims),
            )
            if not {item.attempt_id for item in existing.outcomes}.issubset(
                {item.attempt_id for item in existing.dispatch_claims}
            ):
                raise ValueError("provider outcome lacks a durable dispatch claim")
            ProviderTurnHistory(
                intents=(*existing.intents, intent),
                outcomes=existing.outcomes,
                dispatch_claims=existing.dispatch_claims,
            )
            count, total = connection.execute(
                "SELECT (SELECT count(*) FROM intents)+(SELECT count(*) FROM outcomes)+"
                "(SELECT count(*) FROM dispatch_claims), "
                "COALESCE((SELECT sum(length(payload)) FROM intents),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM outcomes),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM dispatch_claims),0)"
            ).fetchone()
            if count >= MAX_PROVIDER_TURNS or total + len(raw) > MAX_ARTIFACT_BYTES:
                raise ValueError("provider turn ledger exceeds retention ceilings")
            connection.execute(
                "INSERT INTO intents(attempt_id,conversation_id,turn_index,payload,payload_digest) "
                "VALUES(?,?,?,?,?)",
                (
                    intent.attempt_id,
                    intent.request.conversation_id,
                    intent.request.turn_index,
                    raw,
                    digest(intent),
                ),
            )
            self._check_database_size(connection)

    def claim_dispatch(self, attempt_id: str, claimed_at: int):
        """Durably reserve one provider send; an unresolved claim is never retried."""
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT payload FROM intents WHERE attempt_id=?", (attempt_id,)
            ).fetchone()
            if row is None:
                raise ValueError("provider dispatch claim has no retained intent")
            if connection.execute(
                "SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt_id,)
            ).fetchone():
                raise ValueError("provider turn already has an outcome")
            if connection.execute(
                "SELECT 1 FROM dispatch_claims WHERE attempt_id=?", (attempt_id,)
            ).fetchone():
                raise ValueError("provider dispatch is already claimed and will not be retried")
            claim = ProviderDispatchClaim(
                attempt_id=attempt_id,
                request_digest=parse_wire(ProviderTurnIntent, row[0]).request_digest,
                claimed_at=claimed_at,
            )
            raw = canonical_bytes(claim)
            if len(raw) > MAX_WIRE_BYTES:
                raise ValueError("provider dispatch claim exceeds wire ceiling")
            count, total = connection.execute(
                "SELECT (SELECT count(*) FROM intents)+(SELECT count(*) FROM outcomes)+"
                "(SELECT count(*) FROM dispatch_claims), "
                "COALESCE((SELECT sum(length(payload)) FROM intents),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM outcomes),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM dispatch_claims),0)"
            ).fetchone()
            if count >= MAX_PROVIDER_TURNS or total + len(raw) > MAX_ARTIFACT_BYTES:
                raise ValueError("provider dispatch ledger exceeds retention ceilings")
            connection.execute(
                "INSERT INTO dispatch_claims(attempt_id,payload,payload_digest) VALUES(?,?,?)",
                (attempt_id, raw, digest(claim)),
            )
            self._check_database_size(connection)
            return claim

    def append_outcome(self, outcome: ProviderTurnOutcome):
        outcome = parse_wire(ProviderTurnOutcome, canonical_bytes(outcome))
        raw = canonical_bytes(outcome)
        if len(raw) > MAX_WIRE_BYTES:
            raise ValueError("provider turn outcome exceeds wire ceiling")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT payload FROM intents WHERE attempt_id=?", (outcome.attempt_id,)
            ).fetchone()
            if row is None:
                raise ValueError("provider outcome has no retained intent")
            if (
                connection.execute(
                    "SELECT 1 FROM dispatch_claims WHERE attempt_id=?", (outcome.attempt_id,)
                ).fetchone()
                is None
            ):
                raise ValueError("provider outcome has no durable dispatch claim")
            intent = parse_wire(ProviderTurnIntent, row[0])
            result = outcome.result
            if (
                result.request_digest != intent.request_digest
                or result.provider != intent.request.provider
                or result.model != intent.request.model
                or result.settings_digest != intent.request.settings_digest
                or outcome.recorded_at < intent.recorded_at
            ):
                raise ValueError("provider outcome differs from its submitted intent")
            count, total = connection.execute(
                "SELECT (SELECT count(*) FROM intents)+(SELECT count(*) FROM outcomes)+"
                "(SELECT count(*) FROM dispatch_claims), "
                "COALESCE((SELECT sum(length(payload)) FROM intents),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM outcomes),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM dispatch_claims),0)"
            ).fetchone()
            if count >= MAX_PROVIDER_TURNS or total + len(raw) > MAX_ARTIFACT_BYTES:
                raise ValueError("provider outcome ledger exceeds retention ceilings")
            connection.execute(
                "INSERT INTO outcomes(attempt_id,payload,payload_digest) VALUES(?,?,?)",
                (outcome.attempt_id, raw, digest(outcome)),
            )
            self._check_database_size(connection)
