# Approver startup component

The independent approver listener starts from an existing control database, a private signing key, and a trusted eligibility directory. This is preparatory P06 wiring; it does not establish container isolation or provision approver credentials.

```sh
uv run --locked python -m least_privilege_agent.cli service --component approver --config /absolute/path/approver.json
```

The strict JSON configuration requires absolute `control_database_path`, `directory_path`, and `approver_key_path`; `approver_issuer` and `approver_key_id`; and optional literal-IP `host` and `port` (loopback and 8081 by default). The key must be an owner-only regular file with 32–4096 bytes. Its value must match the issuer used to create short-lived approver credentials; it must not be mounted in the agent or gateway.

The directory is a versioned JSON object with `schema_version: 1` and an `entries` array. Each entry has `schema_version: 1`, an `actor_id`, `role`, one to four `workflow_ids`, and an explicit `active` boolean. Actor/role pairs and workflow IDs are unique. The service reloads this trusted file for every review or decision. A removed, inactive, malformed, or unreadable entry cannot authorize a new decision. The existing approver API also requires the matching signed role/run, a distinct initiator, an active task for a new decision, and the frozen challenge role.

The directory must be controlled by the operator and mounted read-only into the approver process. Updating it is an atomic file replacement on the host. If a reload fails, the API returns `503` without recording approval. The final P06 topology must prove the agent cannot reach this listener or read this directory and key.
