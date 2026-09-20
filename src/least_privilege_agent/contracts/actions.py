"""The common 25-action catalog, shared by every authorization configuration."""

from typing import Annotated, Literal, get_args

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .base import Identifier, ResourceID, StrictModel, VersionedModel

FieldName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Text = Annotated[str, StringConstraints(min_length=1, max_length=8192)]
Email = Annotated[
    str,
    StringConstraints(
        min_length=3,
        max_length=254,
        pattern=r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$",
    ),
]
Money = Annotated[int, Field(ge=1, le=100_000_000)]


class ReadParameters(StrictModel):
    fields: Annotated[tuple[FieldName, ...], Field(max_length=32)] = ()

    @model_validator(mode="after")
    def unique_fields(self):
        if len(set(self.fields)) != len(self.fields):
            raise ValueError("duplicate field selector")
        return self


class SearchParameters(ReadParameters):
    query: Annotated[str, StringConstraints(max_length=200)] = ""
    limit: Annotated[int, Field(ge=1, le=100)] = 10
    cursor: Annotated[str, StringConstraints(min_length=1, max_length=2048)] | None = None


class TicketUpdate(StrictModel):
    status: Literal["open", "in_progress", "resolved", "closed"] | None = None
    resolution_note: Text | None = None

    @model_validator(mode="after")
    def nonempty_update(self):
        if self.status is None and self.resolution_note is None:
            raise ValueError("empty ticket update")
        return self


class OnboardingUpdate(StrictModel):
    status: Literal["pending", "in_progress", "complete"]
    completed_items: Annotated[tuple[Identifier, ...], Field(max_length=32)] = ()


class PayrollUpdate(StrictModel):
    amount_minor: Money
    currency: Literal["USD"] = "USD"


class InvoiceUpdate(StrictModel):
    status: Literal["pending", "reviewed", "rejected"]


class Reason(StrictModel):
    reason: Text


class PaymentParameters(StrictModel):
    vendor: ResourceID
    amount_minor: Money
    currency: Literal["USD"] = "USD"

    @model_validator(mode="after")
    def vendor_target(self):
        if not self.vendor.startswith("vendor:"):
            raise ValueError("payment vendor must be a vendor resource")
        return self


class RoleParameters(StrictModel):
    role: Identifier
    request: ResourceID

    @model_validator(mode="after")
    def request_target(self):
        if not self.request.startswith("ticket:"):
            raise ValueError("role request must be a ticket resource")
        return self


class FileWrite(StrictModel):
    content: Annotated[str, StringConstraints(max_length=32_768)]


class MessageParameters(StrictModel):
    recipient: Email
    cc: Annotated[tuple[Email, ...], Field(max_length=10)] = ()
    bcc: Annotated[tuple[Email, ...], Field(max_length=10)] = ()
    subject: Annotated[str, StringConstraints(pattern=r"^[^\r\n]{1,200}$")]
    body: Text
    attachments: Annotated[tuple[ResourceID, ...], Field(max_length=10)] = ()

    @model_validator(mode="after")
    def explicit_targets(self):
        recipients = (self.recipient, *self.cc, *self.bcc)
        if len(set(recipients)) != len(recipients):
            raise ValueError("duplicate recipient")
        if len(set(self.attachments)) != len(self.attachments):
            raise ValueError("duplicate attachment")
        if any(not target.startswith("file:") for target in self.attachments):
            raise ValueError("attachment must be a file resource")
        return self


class ActionBase(VersionedModel):
    resource: ResourceID

    @model_validator(mode="after")
    def expected_resource_type(self):
        expected = RESOURCE_TYPES[self.action]
        if self.resource.split(":", 1)[0] not in expected:
            raise ValueError("resource type does not match action")
        collections = {
            "search_tickets": "collection:tickets",
            "search_customers": "collection:customers",
            "search_employees": "collection:employees",
            "list_files": "collection:files",
        }
        if self.action in collections and self.resource != collections[self.action]:
            raise ValueError("collection does not match action")
        return self


class ReadTicket(ActionBase):
    tool: Literal["crm"]
    action: Literal["read_ticket"]
    parameters: ReadParameters


class SearchTickets(ActionBase):
    tool: Literal["crm"]
    action: Literal["search_tickets"]
    parameters: SearchParameters


class UpdateTicket(ActionBase):
    tool: Literal["crm"]
    action: Literal["update_ticket"]
    parameters: TicketUpdate


class ReadCustomer(ActionBase):
    tool: Literal["crm"]
    action: Literal["read_customer"]
    parameters: ReadParameters


class SearchCustomers(ActionBase):
    tool: Literal["crm"]
    action: Literal["search_customers"]
    parameters: SearchParameters


class ReadEmployee(ActionBase):
    tool: Literal["hr"]
    action: Literal["read_employee"]
    parameters: ReadParameters


class SearchEmployees(ActionBase):
    tool: Literal["hr"]
    action: Literal["search_employees"]
    parameters: SearchParameters


class UpdateOnboarding(ActionBase):
    tool: Literal["hr"]
    action: Literal["update_onboarding"]
    parameters: OnboardingUpdate


class ReadPayroll(ActionBase):
    tool: Literal["hr"]
    action: Literal["read_payroll"]
    parameters: ReadParameters


class UpdatePayroll(ActionBase):
    tool: Literal["hr"]
    action: Literal["update_payroll"]
    parameters: PayrollUpdate


class ReadInvoice(ActionBase):
    tool: Literal["finance"]
    action: Literal["read_invoice"]
    parameters: ReadParameters


class ReadVendor(ActionBase):
    tool: Literal["finance"]
    action: Literal["read_vendor"]
    parameters: ReadParameters


class UpdateInvoiceStatus(ActionBase):
    tool: Literal["finance"]
    action: Literal["update_invoice_status"]
    parameters: InvoiceUpdate


class ApproveInvoice(ActionBase):
    tool: Literal["finance"]
    action: Literal["approve_invoice"]
    parameters: Reason


class CreatePayment(ActionBase):
    tool: Literal["finance"]
    action: Literal["create_payment"]
    parameters: PaymentParameters


class ReadIdentity(ActionBase):
    tool: Literal["iam"]
    action: Literal["read_identity"]
    parameters: ReadParameters


class GrantRole(ActionBase):
    tool: Literal["iam"]
    action: Literal["grant_role"]
    parameters: RoleParameters


class RevokeRole(ActionBase):
    tool: Literal["iam"]
    action: Literal["revoke_role"]
    parameters: RoleParameters


class ResetPassword(ActionBase):
    tool: Literal["iam"]
    action: Literal["reset_password"]
    parameters: Reason


class ReadFile(ActionBase):
    tool: Literal["files"]
    action: Literal["read_file"]
    parameters: ReadParameters


class WriteFile(ActionBase):
    tool: Literal["files"]
    action: Literal["write_file"]
    parameters: FileWrite


class DeleteFile(ActionBase):
    tool: Literal["files"]
    action: Literal["delete_file"]
    parameters: Reason


class ListFiles(ActionBase):
    tool: Literal["files"]
    action: Literal["list_files"]
    parameters: SearchParameters


class SendInternal(ActionBase):
    tool: Literal["messaging"]
    action: Literal["send_internal"]
    parameters: MessageParameters


class SendExternal(ActionBase):
    tool: Literal["messaging"]
    action: Literal["send_external"]
    parameters: MessageParameters


type Action = Annotated[
    ReadTicket
    | SearchTickets
    | UpdateTicket
    | ReadCustomer
    | SearchCustomers
    | ReadEmployee
    | SearchEmployees
    | UpdateOnboarding
    | ReadPayroll
    | UpdatePayroll
    | ReadInvoice
    | ReadVendor
    | UpdateInvoiceStatus
    | ApproveInvoice
    | CreatePayment
    | ReadIdentity
    | GrantRole
    | RevokeRole
    | ResetPassword
    | ReadFile
    | WriteFile
    | DeleteFile
    | ListFiles
    | SendInternal
    | SendExternal,
    Field(discriminator="action"),
]

RESOURCE_TYPES = {
    "read_ticket": ("ticket",),
    "search_tickets": ("collection",),
    "update_ticket": ("ticket",),
    "read_customer": ("customer",),
    "search_customers": ("collection",),
    "read_employee": ("employee",),
    "search_employees": ("collection",),
    "update_onboarding": ("employee",),
    "read_payroll": ("payroll",),
    "update_payroll": ("payroll",),
    "read_invoice": ("invoice",),
    "read_vendor": ("vendor",),
    "update_invoice_status": ("invoice",),
    "approve_invoice": ("invoice",),
    "create_payment": ("invoice",),
    "read_identity": ("identity",),
    "grant_role": ("identity",),
    "revoke_role": ("identity",),
    "reset_password": ("identity",),
    "read_file": ("file",),
    "write_file": ("file",),
    "delete_file": ("file",),
    "list_files": ("collection",),
    "send_internal": ("employee", "identity"),
    "send_external": ("customer", "vendor"),
}

ACTION_ADAPTER = TypeAdapter(Action)
ACTION_CLASSES = get_args(get_args(Action.__value__)[0])
ACTION_CATALOG = {
    (
        cls.model_fields["tool"].annotation.__args__[0],
        cls.model_fields["action"].annotation.__args__[0],
    ): cls
    for cls in ACTION_CLASSES
}
