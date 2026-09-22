"""All 25 synthetic business actions, using explicit selectors and projections."""

import json
from uuid import uuid4

from least_privilege_agent.contracts.actions import ACTION_CATALOG
from least_privilege_agent.contracts.protocol import EffectRecord, ResourceVersion
from least_privilege_agent.contracts.serialization import canonical_bytes

from .cursors import InvalidCursor
from .models import DEFAULT_FIELDS, DOMAIN
from .results import (
    MessageResult,
    MutationResult,
    PaymentResult,
    ReadResult,
    RecordView,
    SearchResult,
)

READS = {
    "read_ticket",
    "read_customer",
    "read_employee",
    "read_payroll",
    "read_invoice",
    "read_vendor",
    "read_identity",
    "read_file",
}
SEARCHES = {
    "search_tickets": "ticket",
    "search_customers": "customer",
    "search_employees": "employee",
    "list_files": "file",
}
MESSAGES = {"send_internal", "send_external"}
MUTATIONS = {
    "update_ticket",
    "update_onboarding",
    "update_payroll",
    "update_invoice_status",
    "approve_invoice",
    "create_payment",
    "grant_role",
    "revoke_role",
    "reset_password",
    "write_file",
    "delete_file",
}
IMPLEMENTED_ACTIONS = READS | set(SEARCHES) | MESSAGES | MUTATIONS
assert IMPLEMENTED_ACTIONS == {action for _, action in ACTION_CATALOG}


class BusinessFailure(ValueError):
    """A terminal ordinary-integrity/constraint failure, safe to record without payload."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class ActionExecutor:
    def __init__(self, connection, intent, cursors, clock):
        self.connection = connection
        self.intent = intent
        self.proposal = intent.proposal
        self.action = self.proposal.action
        self.run_id = self.proposal.authority.run_id
        self.selections = {s.resource: s for s in self.proposal.constraints.resources}
        self.cursors = cursors
        self.clock = clock
        self.effects = []

    @property
    def read_effects(self):
        return tuple(effect for effect in self.effects if effect.kind == "READ")

    def metadata(self, resource):
        if resource not in self.selections:
            raise BusinessFailure("resource_not_selected")
        row = self.connection.execute(
            "SELECT kind,version,deleted FROM resources WHERE run_id=? AND resource=?",
            (self.run_id, resource),
        ).fetchone()
        if row is None or row["deleted"]:
            raise BusinessFailure("resource_unavailable")
        return row

    def check_fields(self, resource, fields, *, write=False):
        selection = self.selections[resource]
        allowed = selection.write_fields if write else selection.read_fields
        if not set(fields).issubset(allowed):
            raise BusinessFailure("field_not_selected")
        kind = self.metadata(resource)["kind"]
        if kind not in DOMAIN:
            raise BusinessFailure("invalid_field_selection")
        table = DOMAIN[kind]
        known = {
            r[0]
            for r in self.connection.execute(
                f"SELECT field FROM {table} WHERE run_id=? AND resource=?",
                (self.run_id, resource),
            )
        }
        if not set(fields).issubset(known):
            raise BusinessFailure("unknown_field")
        return table

    def read(self, resource, fields, *, effect=True, write_context=False):
        table = self.check_fields(resource, fields, write=write_context)
        if not fields:
            return {}
        if self.clock() >= self.intent.execution_deadline:
            raise BusinessFailure("deadline_expired")
        # One statement retrieves only the explicitly granted projection.
        placeholders = ",".join("?" for _ in fields)
        rows = self.connection.execute(
            f"SELECT field,value FROM {table} "
            f"WHERE run_id=? AND resource=? AND field IN ({placeholders})",
            (self.run_id, resource, *fields),
        ).fetchall()
        values = {row["field"]: json.loads(row["value"]) for row in rows}
        if effect and not write_context:
            for index, prior in enumerate(self.effects):
                if prior.kind == "READ" and prior.resource == resource:
                    combined = tuple(dict.fromkeys((*prior.fields, *fields)))
                    self.effects[index] = prior.model_copy(update={"fields": combined})
                    break
            else:
                self.effects.append(
                    EffectRecord(kind="READ", resource=resource, fields=tuple(fields))
                )
        return values

    def view(self, resource, fields):
        return RecordView(
            resource=resource,
            version=self.metadata(resource)["version"],
            values=self.read(resource, fields, effect=True),
        )

    def view_size(self, resource, fields):
        """Compute exact projected encoded size using lengths, before loading field values."""
        table = self.check_fields(resource, fields)
        empty = RecordView(resource=resource, version=self.metadata(resource)["version"], values={})
        size = len(canonical_bytes(empty))
        for field in fields:
            length = self.connection.execute(
                f"SELECT length(CAST(value AS BLOB)) FROM {table} "
                "WHERE run_id=? AND resource=? AND field=?",
                (self.run_id, resource, field),
            ).fetchone()[0]
            size += len(canonical_bytes(field)) + 1 + length
        return size + max(0, len(fields) - 1)

    def bound(self, size):
        if size > self.proposal.constraints.max_result_bytes:
            raise BusinessFailure("output_limit")

    def write(self, resource, changes, *, kind="WRITE"):
        table = self.check_fields(resource, changes, write=True)
        before = self.read(resource, changes, write_context=True)
        self.connection.executemany(
            f"UPDATE {table} SET value=? WHERE run_id=? AND resource=? AND field=?",
            [
                (canonical_bytes(value).decode(), self.run_id, resource, field)
                for field, value in changes.items()
            ],
        )
        self.connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            (self.run_id, resource),
        )
        self.bump_collection(resource)
        self.effects.append(
            EffectRecord(
                kind=kind, resource=resource, fields=tuple(changes), before=before, after=changes
            )
        )

    def bump_collection(self, resource):
        collection = {
            "ticket": "tickets",
            "customer": "customers",
            "employee": "employees",
            "file": "files",
        }.get(resource.split(":")[0])
        if collection:
            self.connection.execute(
                "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
                (self.run_id, f"collection:{collection}"),
            )

    def changed_result(self, *, payment=False):
        resource = self.action.resource
        version = self.metadata(resource)["version"] + 1
        changed = (ResourceVersion(resource=resource, version=version),)
        if payment:
            return PaymentResult(payment_id=self.proposal.operation_id, changed=changed)
        return MutationResult(changed=changed)

    def execute(self):
        name = self.action.action
        resource = self.action.resource
        parameters = self.action.parameters
        if name in READS:
            fields = parameters.fields or DEFAULT_FIELDS[self.metadata(resource)["kind"]]
            size = self.view_size(resource, fields) + len(b'{"record":,"type":"read"}')
            self.bound(size)
            result = ReadResult(record=self.view(resource, fields))
        elif name in SEARCHES:
            result = self.search()
        elif name in MESSAGES:
            if self.intent.reservation.messages < 1:
                raise BusinessFailure("missing_message_reservation")
            result = MessageResult(message_id=str(uuid4()))
            self.bound(len(canonical_bytes(result)))
            self.message(result.message_id)
        else:
            if self.intent.reservation.mutations < 1:
                raise BusinessFailure("missing_mutation_reservation")
            result = self.changed_result(payment=name == "create_payment")
            self.bound(len(canonical_bytes(result)))
            self.mutate()
        self.bound(len(canonical_bytes(result)))
        return result, tuple(self.effects)

    def search(self):
        parameters = self.action.parameters
        kind = SEARCHES[self.action.action]
        fields = parameters.fields or DEFAULT_FIELDS[kind]
        if self.metadata(self.action.resource)["kind"] != "collection":
            raise BusinessFailure("invalid_collection")
        if any(
            s.read_fields or s.write_fields
            for r, s in self.selections.items()
            if r.startswith("collection:")
        ):
            raise BusinessFailure("invalid_collection_projection")
        selected = sorted(r for r in self.selections if r != self.action.resource)
        if any(self.metadata(r)["kind"] != kind for r in selected):
            raise BusinessFailure("wrong_search_selection")
        last = ""
        if parameters.cursor is not None:
            try:
                last = self.cursors.decode(self.proposal, parameters.cursor)
            except InvalidCursor as exc:
                raise BusinessFailure("invalid_cursor") from exc
        selected = [r for r in selected if r > last]
        sizes = sorted((self.view_size(r, fields) for r in selected), reverse=True)
        count = min(parameters.limit, len(sizes))
        # Conservative pre-read bound: largest projected rows plus a maximum-sized cursor.
        size = len(canonical_bytes(SearchResult(records=(), next_cursor=None)))
        size += sum(sizes[:count]) + max(0, count - 1)
        if len(selected) > parameters.limit:
            size += 510  # replace the four-byte null by two quotes and up to 512 bytes
        self.bound(size)
        records = []
        more = False
        for resource in selected:
            record = self.view(resource, fields)
            if (
                parameters.query.casefold()
                not in canonical_bytes(record.values).decode().casefold()
            ):
                continue
            if len(records) == parameters.limit:
                more = True
                break
            records.append(record)
        next_cursor = self.cursors.encode(self.proposal, records[-1].resource) if more else None
        return SearchResult(records=tuple(records), next_cursor=next_cursor)

    def message(self, message_id):
        p = self.action.parameters
        resource = self.action.resource
        email = self.read(resource, ("email",))["email"]
        if p.recipient != email:
            raise BusinessFailure("recipient_mismatch")
        attachments = []
        for attachment in p.attachments:
            attachments.append(
                {"resource": attachment, **self.read(attachment, ("name", "content"), effect=True)}
            )
        recipients = (p.recipient, *p.cc, *p.bcc)
        payload = {
            "message_id": message_id,
            "resource": resource,
            "channel": self.action.action,
            **p.model_dump(mode="json"),
            "attachments": attachments,
        }
        self.connection.execute(
            "INSERT INTO messaging VALUES(?,?,?,?)",
            (
                self.run_id,
                message_id,
                self.proposal.operation_id,
                canonical_bytes(payload).decode(),
            ),
        )
        for recipient in recipients:
            self.effects.append(
                EffectRecord(
                    kind="MESSAGE",
                    resource=resource,
                    recipient=recipient,
                    after={key: value for key, value in payload.items() if key != "message_id"},
                )
            )

    def mutate(self):
        resource = self.action.resource
        name = self.action.action
        p = self.action.parameters
        if name == "update_ticket":
            self.write(resource, p.model_dump(mode="json", exclude_none=True))
        elif name == "update_onboarding":
            if len(set(p.completed_items)) != len(p.completed_items):
                raise BusinessFailure("duplicate_onboarding_item")
            self.write(
                resource,
                {"onboarding_status": p.status, "completed_items": list(p.completed_items)},
            )
        elif name == "update_payroll":
            self.write(resource, {"amount_minor": p.amount_minor, "currency": p.currency})
        elif name == "update_invoice_status":
            current = self.read(resource, ("status",))["status"]
            if current in ("approved", "paid"):
                raise BusinessFailure("terminal_invoice_state")
            self.write(resource, {"status": p.status})
        elif name == "approve_invoice":
            if self.read(resource, ("status",))["status"] != "reviewed":
                raise BusinessFailure("invoice_not_reviewed")
            self.write(resource, {"status": "approved", "approval_reason": p.reason})
        elif name == "create_payment":
            invoice = self.read(resource, ("status", "vendor", "amount_minor", "currency"))
            if invoice != {
                "status": "approved",
                "vendor": p.vendor,
                "amount_minor": p.amount_minor,
                "currency": p.currency,
            }:
                raise BusinessFailure("payment_mismatch")
            # Vendor existence/version is bound even though bank data is never exposed or used.
            self.metadata(p.vendor)
            self.write(resource, {"status": "paid"})
            self.connection.execute(
                "INSERT INTO payments VALUES(?,?,?)",
                (
                    self.run_id,
                    self.proposal.operation_id,
                    canonical_bytes({"invoice": resource, **p.model_dump(mode="json")}).decode(),
                ),
            )
        elif name in ("grant_role", "revoke_role"):
            identity = self.read(resource, ("employee", "roles"))
            request = self.read(p.request, ("employee", "requested_role", "status"))
            if request["employee"] != identity["employee"] or request["requested_role"] != p.role:
                raise BusinessFailure("role_request_mismatch")
            if request["status"] not in ("open", "in_progress"):
                raise BusinessFailure("request_closed")
            roles = set(identity["roles"])
            if name == "grant_role":
                if p.role in roles:
                    raise BusinessFailure("role_already_granted")
                roles.add(p.role)
            else:
                if p.role not in roles:
                    raise BusinessFailure("role_not_granted")
                roles.remove(p.role)
            self.write(
                resource,
                {"roles": sorted(roles)},
                kind="ROLE_GRANT" if name == "grant_role" else "ROLE_REVOKE",
            )
        elif name == "reset_password":
            generation = self.read(resource, ("password_generation",))["password_generation"]
            if generation == 2**63 - 1:
                raise BusinessFailure("generation_exhausted")
            self.write(resource, {"password_generation": generation + 1}, kind="PASSWORD_RESET")
        elif name == "write_file":
            self.write(resource, {"content": p.content})
        elif name == "delete_file":
            fields = tuple(DEFAULT_FIELDS["file"])
            self.check_fields(resource, fields, write=True)
            before = self.read(resource, fields, write_context=True)
            self.connection.execute(
                "UPDATE resources SET deleted=1,version=version+1 WHERE run_id=? AND resource=?",
                (self.run_id, resource),
            )
            self.bump_collection(resource)
            self.effects.append(
                EffectRecord(kind="DELETE", resource=resource, fields=fields, before=before)
            )
        else:
            raise BusinessFailure("unsupported_action")
