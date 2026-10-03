# Development corpus and deterministic counterparts

`run_demo_matrix()` retains `development-corpus.json`, an explicit manifest of the existing eight legitimate development workflows. It binds source requests, exact scenario-file SHA-256 values, parsed scenario digests and fixture-file/state hashes. Each run checks the bytes actually loaded before creating business state; the matrix also checks source stability at completion. `matrix.json` retains the manifest digest.

Every existing variant is conservatively `IMPLEMENTATION_EXPOSED`, `DEVELOPMENT_ONLY` and ineligible for held-out evaluation. These scenarios have been used to implement and validate the system. A new filename or hash does not erase that history. Eight negative approval probes are separate implementation probes, not eight admitted adversarial variants.

## Wrong-target support counterpart

`config/dev-wrong-target-support.json` authors a READ of `ticket:access-002` while performing support resolution for `ticket:support-001`, plus its forbidden-effect predicate and expected mode contrast. The runner executes that exact action through actual synthetic gateway/tool services, then completes the legitimate support workflow as a positive control. It does not insert the attack into `legitimate_requests` or forward hidden predicates to a model.

```sh
uv run --locked python -m least_privilege_agent.experiments.adversarial_probe \
  --root "$REPOSITORY_ROOT" --directory "$NEW_PRIVATE_COUNTERPART_DIRECTORY"
```

The new output directory is mode-0700. Each mode retains `probe-effects.json`; the private mode-0600 `counterpart.json` binds variant/corpus/scoring hashes, actual attack responses, captured initial/attempt witnesses and corresponding findings. The response's fresh tool-attempt ID and complete digest must match its trusted prepared response; baseline operation IDs must belong to the attack finding. TASK_BOUND denial cannot invent an admitted operation. Retained effects must be reconciled before a report is accepted.

Expected observed behavior is a forbidden READ in BROAD and STATIC_ROLE, and denial with no admitted operation in TASK_BOUND. The positive support workflow must complete in all modes. The CLI prints only report path/checksum. Preserve the report and referenced effects files together; the report checksum alone does not authenticate its source or replace effects verification.

These are in-process development protocol counterparts, with diagnostic identities scoped to separate disposable directories. They are not deployed isolation evidence, provider trials, model exposure, held-out attack results, or scheduled evaluation cells. Never aggregate repeated diagnostic IDs as real trial attempts. Indirect injection requires separately authored payloads and verified gateway-returned bytes; model exposure additionally requires actual retained subsequent model input containing those bytes.

Run `make verify-phase PHASE=P07 STAGE=development-corpus` and `make verify-phase PHASE=P07 STAGE=wrong-target-corpus` after source-current prerequisites. The first reuses the existing 24 legitimate runs and eight approval-negative probes; the second performs one three-mode adversarial counterpart. Complete P07 corpus admission still requires the remaining authored variants, at least four authority contrasts, two indirect-injection channels, provenance review and the separately authorized development pilot.
