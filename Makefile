UV ?= uv

.PHONY: bootstrap test lint build
bootstrap:
	$(UV) sync --locked

test:
	$(UV) run --locked pytest

lint:
	$(UV) run --locked ruff check .
	$(UV) run --locked ruff format --check .

build:
	$(UV) build
