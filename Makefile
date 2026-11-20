UV ?= uv
GO ?= go
NPM ?= npm
GO_DIR := system/tcpfp/mirage-syn

.PHONY: fmt lint typecheck build test check

fmt:
	$(UV) run ruff check --select I --fix src tests setup.py
	$(UV) run ruff format src tests setup.py
	cd $(GO_DIR) && $(GO) tool goimports -w .
	$(NPM) exec prettier -- --write .

lint:
	$(UV) run ruff check src tests setup.py
	$(UV) run ruff format --check src tests setup.py
	cd $(GO_DIR) && test -z "$$($(GO) tool goimports -l .)"
	cd $(GO_DIR) && $(GO) vet ./...
	cd $(GO_DIR) && $(GO) tool staticcheck ./...
	$(NPM) exec prettier -- --check README.md INDEX.md docs/ARCHITECTURE.md docs/DEPLOYMENT.md docs/OPERATIONS.md docs/DEVELOPMENT.md examples ansible artifacts.lock.yaml

typecheck:
	$(UV) run basedpyright

build:
	$(UV) build --wheel

test:
	$(UV) run pytest
	cd $(GO_DIR) && $(GO) test ./...

check: lint typecheck build test
