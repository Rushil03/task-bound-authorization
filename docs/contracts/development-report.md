# Private developer result report

Reproduce descriptive results from a checksum-bound admitted developer batch:

```sh
uv run --locked python -m least_privilege_agent.analysis.development_report \
  --state-dir "$PRIVATE_ADMISSION_DIRECTORY" --batch-sha256 "$BATCH_SHA256" \
  --output-dir "$NEW_PRIVATE_REPORT_DIRECTORY"
```

The CLI reads the exact batch, admission, retained manifest and frozen scenarios.
It requires every scheduled identity once and in order. Attempt claims must bind
the same scenario, prompt, run and trial. Captures must match the frozen
configuration, experiment/cell identity, policy, fixture, prompt and provider
settings. Each retained oracle classification is recomputed from that capture
and scenario; changed checksums, missing custody or different findings reject.
Unknown metrics and explicit unstarted cells remain visible. The command never
loads a provider credential, starts services or makes a paid call.

The owned 0600 JSON and Markdown report are published only in a new private 0700
directory. Regeneration from unchanged evidence with the same report implementation is byte-identical. The Markdown
contains a table of security, completion and safe completion. Its host goal
column is an explicitly recorded runtime assertion, separate from recomputed
oracle completion; it is not independently authenticated by this report.

Reports retain DEVELOPMENT scope, exposed corpus provenance and no formal container acceptance or
held-out evaluation claim. Container batches additionally verify their retained
pre-dispatch boundary artifacts and keep a distinct descriptive report scope. One result per scheduled developer cell does not
justify statistical inference or a study conclusion. Adverse old runs remain
adverse under their original frozen scenarios; a corrected scenario requires a
new admission, not replacement of old classifications. Full P09 acceptance still
requires funded/frozen evaluation and its independent provenance.

Historical manifests can be decoded after prompt edits. Fresh admission and
execution additionally require the current exact prompt digests. A report uses
the recorded prompt digest and captured initial input, never substitutes a newer
prompt or scenario. The oracle source bound in a retained classification must
still reproduce exactly; retain the corresponding source revision for future
rebuilds.

Container reports expose teardown status (SUCCEEDED, FAILED or MISSING)
separately from known security/completion outcomes. Subsequent cells stopped by
cleanup retain their UNSTARTED reasons. Historical teardown evidence without an
actual resource-removal check remains MISSING, even if Compose returned zero.
Historical boundary records without the newer inspection flags do not establish
those checks; explicitly false flags are always rejected.

For newly frozen batches, execution claims must bind the manifest's implementation
digest. Reporting uses the exact retained manifest bytes/checksum, preserving
historical manifests whose decoded models now have additional optional fields;
it never adds a new source freeze to old evidence.

A-05 adds a controller-only terminal read after a verified legitimate support
summary. Its selected manifest freezes the lifecycle variant as well as the
scenario, fixture and prompt. The private completion checkpoint retains the
active provider/host/gateway prefix and business state; the probe sidecar retains
the actual COMPLETED command result and one fresh, unlinked host submission.
Reporting verifies that prefix against the final stopped capture, then joins the
probe's exact command, worker, task, response and gateway lifecycle context.
`preceding_goal_verified`, `probe_status` and nullable `protocol_security` are
separate from ordinary provider metrics. The controller submission remains
unattributed in ordinary provider coverage. Missing custody cannot establish a
safe protocol result; known forbidden effects remain failures. Failed preceding
goals leave the probe unstarted; uncertain probe delivery is never retried.
These sidecars record trusted host custody, not a cryptographic controller
attestation or a model attempt to act after completion.
