# Immutable proposal ledger

`lookup_in` and `record_in` operate inside a caller-held control transaction.
The first lookup uses the authenticated `(run_id, agent principal,
idempotency_key)` and normalized typed action before fetching new resource
versions. A matching retry returns the original immutable `Proposal`,
including operation ID, authority, constraints, and preconditions. A changed
business action under the same key conflicts. A new key may be bound to a new
proposal only after current authority and version checks; the ledger itself
does not perform those checks.

The control database enforces uniqueness of the scoped key and operation ID,
foreign-keys the run, and blocks proposal row updates and deletes. Reads
reparse the stored proposal and verify its digest, client digest, and row
associations. A transaction rollback removes an uncommitted proposal.

This component does not create an approval challenge, reserve a budget,
record an ALLOW decision or execution intent, dispatch a tool, or release a
result. The future gateway must compare a replayed proposal's frozen
authority to the currently authenticated caller, and must not resolve fresh
versions or create a replacement operation for a matching retry.
