.PHONY: install lint types test eval check
install:
	uv venv --python 3.12 .venv && uv pip install -e ".[service,dev]"
lint:
	ruff check . && ruff format --check .
types:
	mypy
test:
	pytest
eval:
	python -m gatewatch.eval.cli
check: lint types test
