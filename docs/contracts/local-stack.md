# Disposable loopback stack

This provisions a synthetic support run for real HTTP service wiring. All processes run as the same local user; this is not an isolation boundary or production deployment. No provider, model, or real enterprise system is used.

From the repository root, select a **new, nonexistent directory whose parent exists**, preferably outside the checkout:

```sh
uv run --locked python -m least_privilege_agent.cli provision-local --state-dir /absolute/path/new-stack
```

The command creates a mode-0700 directory with eight distinct random mode-0600 keys, private synthetic databases, frozen workflow/risk copies, a principal catalog, an independent approver directory, four service configurations, and `stack.json`. It registers one TASK_BOUND support assignment; it does not create or activate a task or issue bearer credentials. Existing directories are rejected, including empty directories and symlinks. A failed provision may leave partial files: diagnose the failure, then choose a new directory. Do not reuse partial state.

Default listener ports are gateway 8080, approver 8081, tools 8082, and controller 8083, all bound to `127.0.0.1`. Use `--base-port 18080` to select a different consecutive four-port range. Ports are not reserved by provisioning; startup fails if another process owns one. Local HTTP is intentional for this disposable loopback diagnostic. The manual approver operator interface requires HTTPS and is not weakened for this setup.

Start tools first, then controller and approver, then gateway, each in a separate terminal. Use the absolute config paths printed by provisioning (macOS may resolve `/tmp` to `/private/tmp`):

```sh
uv run --locked python -m least_privilege_agent.cli service --component tools --config /absolute/path/new-stack/tools.json
uv run --locked python -m least_privilege_agent.cli service --component controller --config /absolute/path/new-stack/controller.json
uv run --locked python -m least_privilege_agent.cli service --component approver --config /absolute/path/new-stack/approver.json
uv run --locked python -m least_privilege_agent.cli service --component gateway --config /absolute/path/new-stack/gateway.json
```

`GET http://127.0.0.1:8080/ready` must return 200 before admitting actions. Shutdown uses Ctrl-C for each listener; retain the private state for diagnosis and do not commit or upload its keys or databases. The gateway intentionally reads the trusted business database to validate policy preconditions. The controller receives only metadata authority for tool access. This directory is operator custody; never mount the whole directory into an agent.

For a reproducible whole-flow verification, run:

```sh
uv run --locked python -m pytest tests/deployment/test_local_stack.py -q
```

That single integration case provisions fresh state, starts the four real subprocess listeners on an available loopback port range, signs short-lived synthetic controller/reviewer credentials under operator custody, and uses controller HTTP to create/activate a task and issue its agent credential. It executes the authored support scenario, checks HIGH has no effect before approval, rejects agent credentials at the resolver, reviews and resolves the frozen proposal through the approver listener, and checks consumed approval, committed matching receipt, final ticket/message state, and idempotent replay. It stops every subprocess on success or failure. The test also injects an unusable ambient proxy and verifies that internal gateway/controller clients ignore proxy settings and use their configured service origin. It does not use a mocked transport or clock.

`make verify-phase PHASE=P06 STAGE=local-stack` records this component after a same-head P05/full prerequisite. It does not accept P06 network, mount, credential custody, or fresh-container checks; those remain separate requirements.
