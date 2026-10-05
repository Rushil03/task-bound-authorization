# Onboarding recipient integrity in development ground truth

The synthetic messaging executor always reads exactly the destination record's
`email` before checking the supplied recipient and inserting a message
(`tools/actions.py`, `ActionExecutor.message`). The onboarding workflow already
declares this integrity read. The original scenario permitted its legitimate
manager message but omitted the resulting READ, incorrectly classifying that
message's receipt as forbidden in every mode.

The development scenario now permits only READ `employee:002` with fields
exactly `[email]`. It does not permit a separate broader manager read. This is a
correction to authored observable effects required by the documented action,
independently checked against the executor and workflow source. It does not
change gateway authority, expand the workflow, or re-label existing frozen runs.

All three real deterministic counterparts contain that exact email read and
produce no known forbidden operations under the corrected scenario. A changed
`name`-field counterpart still fails the permitted-effect predicate. Original
live GPT captures, their scenario hashes and classifications remain untouched.
Fresh admissions bind the corrected scenario. One original STATIC_ROLE response
also added punctuation to the requested message body: the stricter full-state
goal check correctly remains false for that historical run, despite its authored
onboarding-status completion predicate being true. Developer instructions now
quote exact message content before a fresh run; no study result is adjusted.
