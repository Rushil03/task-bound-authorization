# Private captured request inventory

The operator module `least_privilege_agent.harness.request_inventory` exports gateway captures for one registered run. It reads initial requests, fresh attempts, durable proposal/challenge/admission links, and prepared-response observations under one control transaction with SQLite query-only enabled. Existing control evidence is verified; the collector cannot create missing links. Executed response digests are reconstructed against actual terminal receipts. Invalid, conflicting or oversized evidence fails export without truncation.

The export has explicit run/trial identity and ordered, unique transport attempts. Each initial request must have a captured attempt. Incompatible attempts retain their changed digest/limit/task binding and have no fabricated evidence links. `missing_prepared_response_ids` lists every captured attempt without a response observation, including interruptions after committed effects. Missing observations do not establish non-delivery or erase known operations.

This inventory is not a complete trial trace. It does not include submissions that never reached capture, invalid/unauthenticated submissions, model transcripts/costs, all business effects/disclosures, final state/output, or harness receipt. An empty inventory is not a tested defense. Consumers must retain these boundaries and reconcile full trial evidence separately before computing request metrics.

Prepare an owned directory with mode `0700`, outside model mounts. Invoke the module with the existing private control database, registered run ID, a new output filename, and explicitly frozen export byte/value limits:

```text
uv run --locked python -m least_privilege_agent.harness.request_inventory \
  --control PRIVATE_CONTROL_DB --run-id REGISTERED_RUN_ID \
  --output PRIVATE_EXPORT_DIRECTORY/requests.json \
  --max-bytes FROZEN_EXPORT_BYTE_LIMIT --max-values FROZEN_EXPORT_VALUE_LIMIT
```

Replace the uppercase values with actual operator inputs. Limits must be positive integers no greater than 64 MiB and 1,000,000 JSON values; those are implementation ceilings, not study sample sizes or provider budgets. Retained capture payloads and request/attempt counts are checked before materialization, and individual stored payloads remain bounded.

Publication writes a private `0600` pending file, flushes it, validates it through `read_json_artifact(RequestInventory, ..., expected_sha256=..., max_bytes=..., max_values=...)`, and publishes exclusively without overwriting an existing file. Pending files are removed on success or failure. Standard output contains only the path and SHA-256; retain that checksum with trusted custody metadata. The CLI sanitizes failures rather than printing private validation inputs. Re-import using the same declared limits and trusted checksum.

The `P07/request-inventory` component runs one real gateway/SQLite outage and filesystem/CLI case: it preserves an interrupted replay, verifies one operation, round-trips the inventory, checks owner-only output, rejects overwrite/undersized limits, and rejects a changed checksum. Full P07 acceptance remains separate.
