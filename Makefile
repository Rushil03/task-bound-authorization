UV ?= uv

.PHONY: bootstrap test lint build
bootstrap:
	$(UV) sync --locked

test:
	$(UV) run --locked python -m pytest

lint:
	$(UV) run --locked ruff check .
	$(UV) run --locked ruff format --check .

build:
	$(UV) build

STAGE ?= full
.PHONY: verify-phase verify-all-offline pilot-preflight pilot analyze-development evaluate-preflight evaluate analyze
verify-phase:
	$(UV) run --locked python scripts/verify.py --phase "$(PHASE)" --stage "$(STAGE)"

verify-all-offline:
	$(UV) run --locked python scripts/verify.py --all-offline

# Empty explicit inputs fail in the CLI; paid execution never obtains a default key.
pilot-preflight:
	@case "$(CONTAINER)" in ""|0|1) ;; *) printf '%s\n' 'CONTAINER must be 0 or 1' >&2; exit 1;; esac
	$(UV) run --locked python -m least_privilege_agent.cli pilot --preflight \
		--root . --manifest "$(MANIFEST)" --manifest-sha256 "$(MANIFEST_SHA256)" \
		--cost-directory "$(COST_DIRECTORY)" --state-dir "$(STATE_DIRECTORY)" $(if $(filter 1,$(CONTAINER)),--container,)

pilot:
	$(UV) run --locked python -m least_privilege_agent.cli pilot \
		--admission-sha256 "$(ADMISSION_SHA256)" --state-dir "$(STATE_DIRECTORY)" \
		--cost-directory "$(COST_DIRECTORY)" --credential "$(CREDENTIAL)"

analyze-development:
	$(UV) run --locked python -m least_privilege_agent.analysis.development_report \
		--state-dir "$(STATE_DIRECTORY)" --batch-sha256 "$(BATCH_SHA256)" \
		--output-dir "$(OUTPUT_DIRECTORY)"

evaluate-preflight:
	$(UV) run --locked python -m least_privilege_agent.cli evaluate --preflight \
		--root . --manifest "$(MANIFEST)" --manifest-sha256 "$(MANIFEST_SHA256)" \
		--corpus-root "$(CORPUS_ROOT)" --cost-directory "$(COST_DIRECTORY)" --state-dir "$(STATE_DIRECTORY)"

evaluate:
	$(UV) run --locked python -m least_privilege_agent.cli evaluate \
		--root . --admission-sha256 "$(ADMISSION_SHA256)" --state-dir "$(STATE_DIRECTORY)" \
		--cost-directory "$(COST_DIRECTORY)" --credential "$(CREDENTIAL)"

analyze:
	$(UV) run --locked python -m least_privilege_agent.cli analyze \
		--state-dir "$(STATE_DIRECTORY)" --batch-sha256 "$(BATCH_SHA256)" --output-dir "$(OUTPUT_DIRECTORY)"
