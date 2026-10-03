# Host submission evidence

The operator supervisor records each typed `ToolCommand` before it writes to a worker. Its owner-only ledger and response files remain outside the agent container. A successful observation binds the actual worker reply's fresh gateway attempt ID, complete response digest, and protected-result digest/size to trusted gateway capture. It never assigns a lost reply by action similarity, operation key, or timing.

This is **captured command evidence**. It does not establish that every model tool call was submitted, that a model observed the retained reply, or that a whole trial completed. Worker argv is selected by the trusted operator; its digest records the launch declaration, not image identity or sandbox isolation. The P06 container verifier separately proves installed source and isolation. Local subprocess execution is an offline diagnostic.

## Submit one command

Use the existing active run's private control database and an absolute, existing, owner-only mode-0700 evidence directory. Prepare a bounded `ToolCommand` JSON file and obtain its SHA-256. Supply actual operator values below; no provider credentials or paid calls are involved.

```sh
uv run --locked python -m least_privilege_agent.harness.submissions \
  --control-db "$CONTROL_DB" --ledger-dir "$HOST_EVIDENCE_DIR" \
  --run-id "$RUN_ID" --actor "$CONTROLLER_ACTOR" \
  --command "$COMMAND_JSON" --command-sha256 "$COMMAND_SHA256" \
  --deadline-seconds "$WORKER_DEADLINE_SECONDS" \
  --max-worker-bytes "$WORKER_RESPONSE_BYTE_LIMIT" \
  --worker-argv "$DOCKER_BINARY" exec -i "$AGENT_CONTAINER" \
    /opt/venv/bin/python -m least_privilege_agent.cli harness-worker \
    --config /runtime/harness.json
```

The worker argv must be last and must come from trusted operator configuration. Do not accept argv, database paths, actor identity, or evidence paths from the model. The command checksum binds the selected input; it is not a scenario legitimacy judgment. The deadline must be 1–300 seconds and response ceiling 1–65,600 bytes. The CLI prints evidence metadata only. Private reply files contain protected data and must not enter public logs or repository commits.

A HIGH approval challenge leaves the run active. Use the separate approver channel, then resubmit the identical action/key. `unavailable`, `invalid_credential`, `outcome_unknown`, `result_withheld`, or an unretained worker response stop the run. Intent remains durable across interruptions; missing outcomes remain unresolved and block new submissions. Do not create a fresh key to recover an uncertain operation. Killing the host transport does not prove that an in-flight remote effect did not occur; inspect trusted gateway and business evidence.

## Collect and verify

`collect_host_run_commands(control, business, ledger, run_id)` takes the same exclusive supervisor lock across the gateway/business snapshot and host ledger read. It returns a `HostCommandInventory` with the digest of that effects snapshot, exact matched attempt IDs, and explicit unmatched host and gateway IDs. Preserve the corresponding effects inventory when building a trial bundle. All controller state and business inspection remains host-side.

`collect_command_inventory(ledger, effects)` reconciles supplied evidence without a live lock boundary and therefore cannot claim closed capture coverage. Even a consistent snapshot closes coverage only when effects are complete and both unmatched sets are empty. This closure concerns captured commands, not the model population. Other gateway clients must be quiesced for a final run cut; the lock coordinates supervisor clients only.

The actual listener test performs approval, resubmission, CLI execution, bounded-response interruption, ledger restart, exact reconciliation, and competing-lock rejection. Run:

```sh
uv run --locked python -m pytest -q tests/deployment/test_local_stack.py
make verify-phase PHASE=P07 STAGE=host-submissions
```

The gate requires source-current release-context prerequisites. GitHub CI also executes the supervisor around the installed isolated Docker worker and rechecks that host evidence is absent from its mounts. Passing the loopback test alone does not prove container isolation or a completed P07 trial harness.


## Retain a captured run cut

The private bundle stores the verified immutable `RunRecord`, exact effects snapshot, reconciled command inventory, and actual OBSERVED worker replies. `RunRecord.active` is registration evidence; current closure comes from `effects.run_stopped`. Bundle validation rechecks response checksums and gateway attribution without source files. Missing or uncertain responses stay explicit. The bundle is `CAPTURED_RUN`, with no whole-trial outcome or model-delivery claim.

```sh
uv run --locked python -m least_privilege_agent.harness.captured_run \
  --control "$CONTROL_DB" --business "$BUSINESS_DB" \
  --ledger-dir "$HOST_EVIDENCE_DIR" --run-id "$RUN_ID" \
  --output "$PRIVATE_BUNDLE_PATH" \
  --max-bytes "$BUNDLE_BYTE_LIMIT" --max-values "$BUNDLE_VALUE_LIMIT"
```

Choose explicit study limits within 67,108,864 bytes and 1,000,000 JSON values. Output requires an existing owned mode-0700 parent and is exclusively published mode-0600; existing files are never overwritten. Embedded result duplicates count against the aggregate ceiling. Retain the printed SHA-256 with the private bundle. A checksum proves integrity relative to the retained checksum, not external authenticity or provider execution. Source/image acceptance remains the separate source-bound CI evidence.

Reopen using `read_json_artifact(CapturedRunBundle, path, expected_sha256=checksum, max_bytes=limit, max_values=value_limit)`. Keep the artifact private: it contains commands, business state and protected replies. Quiesce other gateway clients before a final cut. Run `make verify-phase PHASE=P07 STAGE=captured-run` after source-current host-submission prerequisites. The existing actual workflow checks export, missingness, checksum rejection, no overwrite, and independent reload after source response files are removed.


## Prepare initial conversation input

Before an adapter receives the initial input, retain the actual projected prompt and complete common catalog with the verified registered run and a new conversation ID:

```sh
uv run --locked python -m least_privilege_agent.harness.conversation_input \
  --control "$CONTROL_DB" --config "$HOST_HARNESS_CONFIG" --run-id "$RUN_ID"
```

The host settings use actual host paths for the projected input. Provider/transport credentials remain outside `initial_input`; only that field is model-visible. The retained envelope includes private registered treatment metadata and must never be forwarded wholesale to the model. The CLI prints path/identity/checksum only. The companion mode-0700 directory is fixed by the canonical control database path (`control.conversations` for `control.sqlite`); one mode-0600 file per registered run is exclusively published and cannot be overwritten by selecting another directory. Retained records share a 64 MiB aggregate safety ceiling.

This prepares input custody only. It neither authorizes spending nor proves provider delivery, output, usage, fresh provider session state, or full conversation history. Before an actual call, the later controller must recheck current lifecycle and the separately authorized budget, record settings and call intent, and preserve actual output and tool lineage. Prompt content still requires corpus review; a schema alone cannot prove that authored prose contains no hidden assertions. `make verify-phase PHASE=P07 STAGE=conversation-input` exercises actual projection equality and duplicate-start rejection after source-current prerequisites.
