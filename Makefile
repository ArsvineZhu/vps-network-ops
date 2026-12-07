UV ?= uv
.DEFAULT_GOAL := check
.PHONY: check check-python check-go fmt

fmt:
	$(UV) run --locked ruff check --select I --fix src tests
	$(UV) run --locked ruff format src tests
	gofmt -w dataplane

check: check-python check-go

check-python:
	$(UV) sync --locked
	$(UV) run --no-sync ruff check src tests
	$(UV) run --no-sync ruff format --check src tests
	$(UV) run --no-sync basedpyright
	$(UV) run --no-sync pytest
	$(UV) build --wheel --out-dir build

check-go:
	test -z "$$(gofmt -l dataplane)"
	go -C dataplane vet ./...
	go -C dataplane test ./...
