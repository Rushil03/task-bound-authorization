# Controller startup component

The controller listener starts from an existing control database and trusted catalogs. It uses a metadata-only service key to derive task scope from the tool HTTP route, then records tasks and issues agent credentials through the existing controller API. This is preparatory P06 service wiring; provisioning runs, assigning controller credentials, and container isolation remain separate work.

```sh
uv run --locked python -m least_privilege_agent.cli service --component controller --config /absolute/path/controller.json
```

The strict JSON configuration requires absolute paths for `control_database_path`, `principal_catalog_path`, `workflow_catalog_path`, `risk_policy_path`, `controller_key_path`, `task_key_path`, `baseline_key_path`, and `metadata_key_path`. It also requires `controller_issuer`, `controller_key_id`, `agent_issuer`, `task_key_id`, `baseline_key_id`, `tool_issuer`, `tool_subject`, `metadata_key_id`, `tool_base_url`, and `operation_timeout_seconds`. Optional `host` and `port` default to loopback and 8083. The tool URL must be an HTTP(S) origin with an explicit port; the bind host must be a literal IP. All four key files must be distinct, owner-only regular files containing 32–4096 bytes. The controller receives no tool execution or fixture-admin key.

At startup, the listener validates catalog and policy inputs, the existing control schema, and active-run policy hashes. For task creation, it signs a short-lived `lpa-metadata` token for the bound run, calls `POST /v1/metadata`, and parses the strict response before compiling the task. A tool metadata failure returns an unknown controller outcome without creating a new task. The metadata key and issuer must match the tool service configuration; task/baseline keys must match the gateway configuration. No service key belongs in the agent container.

The local integration check creates a task through the actual tool API app, activates it, issues a task credential, and verifies that credential against the shared control state. Real listener reachability, startup ordering, and adversarial container probes remain P06 acceptance work.

Internal metadata HTTP clients disable environment proxy and certificate configuration inheritance (`trust_env=False`); the explicit tool origin controls routing. HTTPS deployments must configure TLS trust explicitly.
