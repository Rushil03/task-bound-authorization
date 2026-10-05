# Synthetic service containers

This assembles the trusted synthetic services for P06. It uses the runtime image and separate tool execution/control listeners. It starts a provider-neutral harness on the intended networks but has no model/provider adapter or provider access; full P06 acceptance remains outstanding.

Run as a non-root operator with Docker Engine and Docker Compose available:

```sh
docker build --target runtime -t lpa-runtime .
uv run --locked python -m least_privilege_agent.cli provision-container --state-dir /absolute/path/new-container-stack
docker compose -p lpa-local -f /absolute/path/new-container-stack/compose.yaml config --quiet
docker compose -p lpa-local -f /absolute/path/new-container-stack/compose.yaml up --detach --wait --wait-timeout 90
```

The state directory must be nonexistent and its parent must exist. Provisioning uses fresh private random keys and a synthetic TASK_BOUND support assignment. The generated manifest replaces local listener configurations with container configurations. Use the resolved absolute paths printed by the command; do not use local-stack startup instructions with container state.

The deployment intentionally uses the non-root operator's UID/GID so private bind-mounted keys remain readable by their owner. Runtime services have read-only root filesystems, dropped capabilities, no-new-privileges, private temporary filesystems, individual read-only input/key/config mounts, and only their required writable database directories. No service port is published. The controller receives metadata and agent-credential issuance keys; it receives neither tool execution nor fixture-admin keys. The approver receives only its own signing key. The execution tool listener receives only the gateway service key; control receives metadata/admin service keys. Both share the synthetic business database and Engine cursor key. The gateway also reads that database for trusted precondition checks.

The fixed `172.30.11.0/24`, `172.30.12.0/24`, and `172.30.13.0/24` ranges are chosen development addresses, not production configuration. If they conflict with local routes or another stack, stop rather than changing only one binding. Gateway actions bind to `172.30.11.10:8080`, tool execution to `172.30.12.20:8090`, tool metadata/admin to `172.30.13.20:8091`, controller to `172.30.13.30:8083`, and approver to `172.30.13.40:8081`. Each tool listener has a separate container sharing the same business state. The three service networks are internal; Docker network membership does not replace endpoint credentials. See [Docker network behavior](https://docs.docker.com/reference/compose-file/networks/) and [service mount/security options](https://docs.docker.com/reference/compose-file/services/).

Gateway health probes use `/ready`; tool probes use `/health`. Controller and approver checks establish only that their TCP listener opened. The verification flow separately exercises their authenticated APIs. Inspect `docker compose ... ps` if startup fails; keep private logs/state under operator custody. Do not upload the generated directory or mount it into an agent.

Run the actual-container diagnostic from the repository root after building `lpa-runtime`:

```sh
uv run --locked python tests/deployment/verify_container_stack.py --root . --output artifacts/container/stack-probe.json
```

It starts a unique disposable Compose project, inspects actual service mount/security/port configuration, creates and activates a task through controller HTTP, and hands only the issued agent token to diagnostic code executed inside the opt-in agent-origin container. The persistent `agent-origin` harness container mounts only its projected prompt, fixed transport settings, and agent bearer credential file read-only, and joins only agent_data plus provider. It receives no signing keys, policies, databases, or evaluator assertions. Trusted control probes use separate ephemeral containers. The script exercises all three authored support actions, no HIGH effect before independent approval, consumed approval/committed matching receipt, final ticket/message state, and duplicate-free retries. It probes direct tool/control IPs and DNS, administrative forwarding through the gateway, unauthenticated actions, and private filesystem paths. A follow-up matrix rejects six agent/controller/approver credential substitutions from a trusted control-network diagnostic container. It invalidates and restores the principal catalog under operator custody, requires gateway readiness and authenticated admission to return 503 with no business effect while invalid, then restarts the idle tool execution and gateway services and replays the committed HIGH operation with a freshly issued agent token. The replay must retain its original operation ID and create no new effect. This covers idle restart persistence, not an in-flight crash cut. Probe code lives only under tests and does not provide a model shell tool.

The script exports a sanitized summary and runtime image ID, stops/removes its Compose resources, and removes its private temporary state. A probe failure exits unsuccessfully; missing Docker is not a skip or a passing result. Docker is unavailable on the current workstation, so local checks cover generated inputs and ordinary live listeners; actual-container evidence must come from CI.

For a retained component report, CI runs `make verify-phase PHASE=P06 STAGE=container-stack` after the same-head tool-listeners gate and runtime image build. This component covers host-address probes, credential substitutions, idle restart, outage recovery, and redaction within the documented synthetic scope. CI then runs the full cumulative technical gate; independent developer reproduction remains the separate acceptance requirement.

For a manually started stack, stop services with:

```sh
docker compose -p lpa-local -f /absolute/path/new-container-stack/compose.yaml down --volumes --remove-orphans
```

Bind-mounted private state remains for diagnosis; remove it only after it is no longer needed. Every new verification run uses new state and credentials.

The actual-container script also substitutes eight distinctive randomly generated test-only signing/cursor key markers before startup. It keeps marker keys and issued bearer tokens in private memory and scans successful agent-origin responses, resolved Compose configuration, inspected container environment/mount/command configuration, service logs, and the exported summary for exact secret material. The log scan requires a real service startup entry as a positive control. Only the pass/fail summary is exported; keys, bearer tokens, raw logs, and response bodies are not retained. This covers the deployed synthetic services and diagnostic agent responses, not future provider prompts/transcripts.

The generated `diagnostic` profile starts the non-root provider-neutral `agent-origin` harness on the internal agent network and non-internal provider network. All agent-side probes execute inside this persistent boundary, including tested host bridge addresses/service ports; actual inspection checks its two network memberships and exact three read-only projection/settings/credential mounts. Other services never join provider. Agent actions execute through the production harness gateway executor; a separate probe verifies the actual common model-input projection. No provider adapter or model-driven trial is implemented. Docker supports containers attached to internal and external-access networks; see [Docker networking](https://docs.docker.com/engine/network/). Start the diagnostic boundary with `docker compose --profile diagnostic -p <unique-project> -f <private-state>/compose.yaml up --detach --wait`. The runtime exposes typed action commands only. Diagnostic shell code remains under tests and is not a model tool. P07 must add the selected provider adapter, request ledger, conversations, and collection before model trials.

A deployed outage cut stops the tool execution service before a fresh authorized READ. The gateway must retain UNKNOWN, expose no result, become unready, and block a new key. After the tool is healthy and the gateway restarts, startup reconciliation seals the same operation as FAILED_NO_EFFECT, readiness recovers, and same-key replay returns that terminal denial. Trusted control/tool records and unchanged business state verify the result. This is an interrupted dispatch before tool access; it does not prove a process crash during protected READ or commit.
Tool listener configuration accepts exactly its service credential roles: execution requires the gateway key and excludes metadata/admin keys; control requires metadata/admin keys and excludes the gateway key. Combined loopback diagnostics still require all three. Both tool processes currently initialize the shared Engine and receive the distinct cursor key. The generated mounts and actual-container inspection enforce the service-key exclusions; missing required or extra unrelated keys fail configuration before the database/listener opens.


## Fresh-checkout offline verification

A different developer must record their identity and reviewed commit separately before P06 is marked DONE. CI's fresh checkout provides automated technical evidence, not that human acceptance. With the pinned Python/uv versions in README and working Docker Engine/Compose, use a new checkout and no provider credentials:

```sh
git clone https://github.com/Rushil03/task-bound-authorization.git lpa-independent-rebuild
cd lpa-independent-rebuild
git checkout --detach <reviewed-commit-sha>
git rev-parse HEAD
make bootstrap
docker build --target runtime -t lpa-runtime .
make verify-all-offline
```

The cumulative command validates the dependency graph, executes each required component once, and then runs the full technical isolation gate. The container probe creates a fresh private temporary state directory, newly generated keys, empty databases, and a unique Compose project. It activates the authored synthetic task through the controller, runs authenticated positive actions and bypass/restart/redaction checks, and tears down containers/volumes even on failure. Each subsequent invocation resets by provisioning new state; no earlier database or token is reused. Fixed subnet collisions fail and must be resolved before rerunning. Only the sanitized report is retained in `artifacts/container/stack-probe.json`; the phase records hash-bind that report and all transitive prerequisite evidence to source dependencies.

P06/full rejects a dirty checkout, unavailable current container evidence, invalid report shape, missing required proof fields, checksum changes, and stale dependency evidence. Its six registered cases reuse the existing configuration, live service, readiness, and locked-runtime checks together with the actual Docker report, rather than creating duplicate Docker suites. Inspect `artifacts/verification/<commit>/P06/*/gate.json` for `stage: full`, `status: PASS`, all six case counts, and prerequisite/artifact hashes. Keep the exact commit, image ID, commands, gate paths/checksums, and independent developer review in the delivery record. The CLEAN-CHECKOUT import case verifies the pinned runtime/dependency imports; the clean-source check and actual deployed report provide the automated technical proof. The Docker probe compares every installed package file to checkout source, verifies installed distribution versions against the lock and Python patch, and requires all six inspected containers to use the recorded image ID. A compatible stale runtime tag cannot pass. Full P06 remains IN_PROGRESS until that developer reproduces this procedure; P07 model calls remain blocked by that acceptance and funded settings.

## Directed provider developer workflow

The support demo's `--container` mode keeps OpenAI credentials, budget/provider
ledgers and orchestration on the trusted host. Tool actions use the installed
harness worker inside the actual restricted agent container; controller and
approver requests use their separately credentialed real listeners through
trusted service execution. The agent receives only its read-only transport,
projection and harness configuration mounts. In this mode it joins only
`agent_data`; it has no provider egress, control network, signing key or database
mount. Before any provider dispatch, inspection checks actual mounts, user,
read-only filesystem, capabilities, security options, networks and every
installed package source hash against the current host package.

Build the current runtime image, then use the same existing private project
spending ledger and owned 0600 credential file as the loopback demo:

```sh
docker build --target runtime -t lpa-runtime .
uv run --locked python -m least_privilege_agent.experiments.openai_support_demo \
  --root . --cost-directory "$EXISTING_PRIVATE_COST_DIRECTORY" \
  --credential "$PRIVATE_OPENAI_ENV_FILE" --container
```

No key belongs in Compose environment, mounts or CI secrets. Each invocation
provisions fresh run/trial identities and a unique Compose project. Initial and
final business snapshots remain private. After stopping the run, the driver
retains the provider capture and developer classification before teardown,
including unresolved claims on failure. Teardown exit evidence is private;
a failed teardown prevents successful command completion. Fixed subnet
collisions require operator resolution before dispatch; concurrency uses separate
worktrees/namespaces and one spending integrator, not independent budget ledgers.

The automated container probe uses these production control transports and
boundary inspection with actual services and an authorized tool workflow, without
provider credentials. That check is required in CI. The local host used for this
change has no Docker executable; declaration checks and missing-Docker rejection
are local evidence only. A paid container-backed conversation must actually run
before it can be accepted; neither a loopback success nor CI's provider-free
probe satisfies that requirement or the owner's independent P06 rebuild.

## Local Colima runtime selection

For macOS development without Docker Desktop, a dedicated Colima profile can
run the real Docker topology. This project was exercised with a named
`least-privilege-agent` profile; it does not change the active Docker context.
See the [Colima installation/runtime documentation](https://github.com/abiosoft/colima).

```sh
brew install colima docker docker-compose docker-buildx
colima start least-privilege-agent --activate=false --ssh-config=false \
  --cpu 2 --memory 4 --disk 15 --mount "$PWD:w"
export DOCKER_HOST="unix://$HOME/.colima/least-privilege-agent/docker.sock"
```

Use a private Docker configuration with `cliPluginsExtraDirs` pointing to the
Homebrew Docker plugin directory, and select it through `DOCKER_CONFIG`. Preserve
existing Docker configuration instead of overwriting it. When running the
container probe, set `TMPDIR` to a private directory under the mounted checkout;
otherwise its temporary bind-mount sources are outside the VM's shared tree.

The trusted host copies Docker host/context/config selection into explicit
client arguments before launching a supervised worker. The worker continues to
receive a sanitized environment; provider credentials are never propagated.
Boundary inspection uses the same selected daemon as Compose and the worker.
Do not change the selected daemon while a run is in progress. Stop the dedicated
VM with `colima stop least-privilege-agent` after all project containers stop.

Live developer workflows are selected with `--label` on
`least_privilege_agent.experiments.openai_support_demo`; despite its historical
module name, it supports all eight exposed scenarios. The standalone demonstration uses TASK_BOUND. `pilot --preflight --container`
prepares three-mode container admissions; the checksum-bound execution command
then consumes those exact stores and identities. It does not replace them with
a newly provisioned run.

The pre-dispatch inspector verifies the daemon's actual `Internal` flag for
each attached network and rejects unexpected, duplicate or non-bind mounts.
Run `uv run --locked python tests/deployment/verify_container_boundary_failures.py`
against the selected daemon to exercise real external-network and unexpected
volume rejection without provider calls. Both fault topologies are removed
afterward; the host temporary directory must be mounted into the VM.
Compose can return zero while a network remains in use. Paid execution therefore
also checks project-labelled containers, networks and volumes after teardown,
and stops the batch if removal fails or cannot be established.

Paid container admission resolves the actual local `lpa-runtime` image ID and
pins all services to that ID, preventing later tag changes from changing an
admitted runtime. Pre-dispatch daemon inspection verifies every provisioned
service image against the frozen ID. Prototype/provider-free topologies without
an image freeze cannot be consumed by the paid admitted executor.
