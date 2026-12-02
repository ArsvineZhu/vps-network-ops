UV ?= uv
.DEFAULT_GOAL := check
.PHONY: check check-python check-node check-shell fmt

fmt:
	$(UV) run --locked ruff check --select I --fix src tests
	$(UV) run --locked ruff format src tests

check: check-python check-node

check-python:
	$(UV) sync --locked --group lab
	$(UV) run --no-sync ruff check src tests
	$(UV) run --no-sync ruff format --check src tests
	$(UV) run --no-sync basedpyright
	$(UV) run --no-sync pytest
	$(UV) build --wheel --out-dir build

check-node:
	mkdir -p build
	$(UV) run --locked vps-ops package-node --output build/vps-ops-node.pyz
	$(UV) run --no-project --python 3.12 python -IS build/vps-ops-node.pyz --help

check-shell:
	shfmt -i 2 -d tests/lab
	shellcheck tests/lab/*.sh
