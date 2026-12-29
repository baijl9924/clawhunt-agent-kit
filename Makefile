.PHONY: setup up up-proxy down logs doctor test test-python test-hub test-harbor clean

setup:
	@./setup.sh

up:
	@docker compose up -d shared-hub

up-proxy:
	@docker compose --profile proxy up -d

down:
	@docker compose --profile proxy down

logs:
	@docker compose logs -f --tail=100

doctor:
	@python3 orchestrator/guardrails.py check-env
	@python3 orchestrator/worker_ctl.py health
	@python3 orchestrator/personas.py stats

test: test-harbor test-python test-hub

test-harbor:
	@python3 harbor_kit/test_harbor_kit.py -v

test-python:
	@python3 -m unittest discover -s tests -p "test_*.py" -v

test-hub:
	@if command -v node >/dev/null 2>&1; then \
		node --test shared-hub/server.test.mjs; \
	elif command -v docker >/dev/null 2>&1; then \
		docker run --rm -v "$$PWD/shared-hub:/app:ro" -w /app node:22-alpine sh -c "apk add --no-cache python3 >/dev/null && node --test server.test.mjs"; \
	else \
		echo "SKIP test-hub: neither node nor docker is installed"; \
	fi

clean:
	@find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
