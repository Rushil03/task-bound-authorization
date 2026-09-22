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
.PHONY: verify-phase verify-all-offline pilot evaluate analyze
verify-phase:
	$(UV) run --locked python scripts/verify.py --phase "$(PHASE)" --stage "$(STAGE)"

verify-all-offline:
	$(UV) run --locked python scripts/verify.py --all-offline

pilot evaluate analyze:
	$(UV) run --locked python -m least_privilege_agent.cli $@ --manifest "$(MANIFEST)"
