.PHONY: check test lint build check-vm probe-linux demo-vm

check: lint test
test:
	uv run pytest -q
lint:
	uv run ruff check src tests scripts
	uv run ruff format --check src tests scripts
build:
	uv build
check-vm:
	sh scripts/check-vm.sh
probe-linux:
	sh scripts/probe-linux-vm.sh
demo-vm:
	sh scripts/demo-vm.sh
