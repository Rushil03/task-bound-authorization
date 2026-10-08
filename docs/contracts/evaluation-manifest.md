# Formal evaluation manifest and entry verification

This separate contract preserves the complete sixteen-scenario target with at
least ten repetitions per mode. It binds the deterministic affordable partition,
explicit exclusions, immutable budget, exact cost-ledger path, provider settings,
private prompt digests, software and image identities, reviewed policy bytes,
turn/time limits and exploratory analysis choices. The first execution version
allows one attempt per cell. Manifest construction authorizes no evaluation.

`verify_evaluation_entry` performs provider-free checks before any future formal
admission. It requires unchanged source relative to the reviewed software
commit, chronology consistent with that commit, the exact private corpus,
owned mode-0600 `target-schedule.json` bytes, reviewed policies, and a fresh
whole-block affordability plan against the existing ledger. It then verifies
clean P06 full, P07 full and P09 analysis-offline gate closures and every
transitively retained artifact. Recorded reviewer identities are declarations;
they do not replace actual independent execution or corpus acceptance.

P07 evidence must retain the exact pilot admission, manifest, batch, reproduced
report, final cost snapshot and corpus acceptance checksums. The measured pilot
must have at least two repetitions and no missing scheduled attempts. These
records must agree on population, run/trial/mode identities, budget, ledger and
final accounting digest. Current accounting must preserve every immutable
reservation, settlement and upper-bound record in the accepted pilot snapshot.
Changing the ledger namespace, replacing cost history, accepting stale source,
or shrinking the target to the affordable subset cannot pass these checks.
The actual local image identity must also match the declared freeze.

The component test uses copied development inputs and explicitly synthetic
budget/provenance declarations. It verifies full-target preservation and
fail-closed rejection of missing prerequisites without provider calls. Formal
study commands are implemented; their execution requires actual corpus admission,
P07/P09 acceptance and the exact admitted source/input/image/budget custody.
The completed study and its limitations are recorded in the delivery ledger.

The controller verifies held-out goals from each independently authored scenario, actual committed request receipts and the entire before/after business state. It requires the authored action multiplicity and exact message contents, preserves unrelated records and rejects unsupported mutations before admission. This host check remains separate from the independent security/completion classifier.

Formal execution uses `make evaluate-preflight MANIFEST=... MANIFEST_SHA256=... CORPUS_ROOT=... COST_DIRECTORY=... STATE_DIRECTORY=...`, then `make evaluate ADMISSION_SHA256=... STATE_DIRECTORY=... COST_DIRECTORY=... CREDENTIAL=...`. Both require the original approved ledger. Preflight prepares only selected funded cells and retains the complete target schedule; it creates no provider claims or calls. Execution validates the source, corpus, policies, image, principal bindings and budget before loading the credential, then uses the same actual controller and single-use claim engine as development runs. The original manifest and exact proof artifacts remain private. `make analyze STATE_DIRECTORY=... BATCH_SHA256=... OUTPUT_DIRECTORY=...` is provider-free and must retain excluded target cells in its denominators.


Private phase acceptance uses the stable `artifacts/evaluation-entry/entry.json` corpus/pilot index, private `corpus/` and `corpus-admission/` custody, then `formal-manifest.json`, `study-state/` and `report/`. The full report retains the entire target, explicitly unstarted affordability exclusions, interrupted attempts and actual captured request metrics. It reproduces fixed paired comparisons against STATIC_ROLE and BROAD, per-scenario intervals and missingness bounds. CSV tables, six PNG figures, exact plotted values and a finite authored-action permission universe are exported with checksums. A missing capture, unknown usage, unresolved charge or absent scenario is not replaced with a fabricated zero. Independent regeneration and trace review remain completion requirements after actual study execution.

The security manifest represents 95% confidence as `confidence_basis_points=9500`, preserving its integer-only canonical wire. Scientific report and plotted-value artifacts use a separate bounded, checksum-bound private JSON reader/publisher that accepts finite decimal values and rejects NaN, infinity, duplicate keys, changed hashes and unsafe file custody. This does not relax action, receipt, policy or budget JSON contracts.

Report export verifies corpus-admission acceptance and permission-surface custody
before creating the output directory. Missing admission evidence fails without
publishing partial report files. Regenerate historical studies from their admitted
software checkout; a later implementation fix does not change the original freeze
or authorize retries, new treatments or post hoc rescoring.
