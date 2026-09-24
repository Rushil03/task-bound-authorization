# Durable operation recovery state

Each LOW/MEDIUM ALLOW intent creates a PENDING state and first append-only event in its admission transaction. A worker must commit `IN_FLIGHT` before sending the intent to the authenticated P02 tool service. An uncertain transport or persistence outcome becomes `UNKNOWN`; neither a timeout nor a missing receipt means no effect. New admissions for that run stop while any operation is IN_FLIGHT or UNKNOWN. The original operation remains available for same-key recovery without a second budget reservation or extended deadline.

Only a typed terminal P02 receipt matching the admitted run, operation ID, and request binding can move IN_FLIGHT or UNKNOWN to TERMINAL. The control store verifies the current state against its contiguous, digest-linked event history. A missing state, altered event, or mismatched receipt fails closed. A terminal receipt allows new admissions again, subject to all ordinary gates. The reservation remains charged conservatively; settlement and release accounting are separate work.

This component supplies the durable state machine and barrier. It does not send HTTP requests, prove a remote receipt was obtained over an authenticated connection, seal a never-attempted operation, run restart reconciliation, or release protected results. Those are required before full P04 completion.
