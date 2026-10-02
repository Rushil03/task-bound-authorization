# Gateway startup component

The gateway listener now accepts an explicit JSON configuration and existing trusted state. This is a preparatory P06 component. It does not provision runs, expose a controller/approver listener, or prove container isolation.

Start it with:

```sh
uv run --locked python -m least_privilege_agent.cli service --component gateway --config /absolute/path/gateway.json
```

`--config` must be an absolute path. The JSON object requires these fields:

| Field | Meaning |
| --- | --- |
| `control_database_path`, `business_database_path` | Absolute paths to existing, pre-provisioned SQLite databases |
| `principal_catalog_path`, `workflow_catalog_path`, `risk_policy_path` | Absolute paths to trusted catalogs and policy |
| `task_key_path`, `baseline_key_path`, `tool_gateway_key_path` | Absolute paths to three distinct owner-only regular files, each containing 32–4096 secret bytes |
| `agent_issuer`, `task_key_id`, `baseline_key_id` | Agent transport issuer and key IDs used when the existing run was provisioned |
| `tool_issuer`, `tool_subject`, `tool_gateway_key_id`, `tool_base_url` | Gateway-to-tool credential identity and an explicit HTTP(S) service origin with port |
| `configuration` | Exactly `BROAD`, `STATIC_ROLE`, or `TASK_BOUND`; must match every active stored run |
| `operation_timeout_seconds`, `per_operation_result_bytes` | Bounded execution deadline and result envelope (maximum 60,000 bytes) |
| `host`, `port` | Literal bind IP and listener port; defaults are loopback and 8080 |

The gateway loads and validates the catalogs, checks that active run policy hashes and configurations match the current snapshot, and reconciles in-flight operations before opening its listener. If recovery leaves an unresolved operation, startup fails. Bad keys, missing databases, or invalid state fail without opening the listener. The configured tool origin and gateway signing key must match the tool service runtime; the agent does not receive that key.

After startup, `GET /ready` returns 200 only while the trusted catalogs still match their startup bindings, both databases can be queried, active runs retain the configured mode and policy, and no admitted operation is in flight or UNKNOWN. It returns a fixed 503 without exposing run details when any check fails. The action route authenticates first and refuses new actions while readiness is false. The probe is not a substitute for reconciling or quarantining an uncertain operation; container orchestration must also stop routing new traffic on 503.

This startup check is not the P06 readiness proof. The final topology still needs real container separation, a positive gateway-to-tool route, restart probes, and a controller provisioning path.

Internal tool HTTP clients disable environment proxy and certificate configuration inheritance (`trust_env=False`). The configured tool origin controls routing; deployment must configure TLS trust explicitly if it uses HTTPS.
