.PHONY: install lint types test web-test eval tune check up keys hunt
install:
	uv venv --python 3.12 .venv && uv pip install -r requirements-dev.lock && uv pip install --no-deps -e .
lint:
	ruff check . && ruff format --check .
types:
	mypy
# Service tests need Postgres and Redis; set TEST_ADMIN_DATABASE_URL and TEST_REDIS_URL
# (without them those tests are skipped, and the rest still run).
test:
	pytest
web-test:
	cd web && npm ci && npm run typecheck && npm test && npm run build
# Published numbers: held-out seeds 100-119. Same output every run.
eval:
	python -m gatewatch.eval.cli heldout
# Threshold tuning: seeds 1-20 only.
tune:
	python -m gatewatch.eval.cli tune
check: lint types test
up:
	docker compose up --build
# make keys NAME=me SCOPE=admin
keys:
	docker compose run --rm keys --name $(NAME) --scope $(SCOPE)
# make hunt Q=top_failing_ips_last_hour   (needs DATABASE_URL)
hunt:
	python -m gatewatch.service.hunting $(Q)
