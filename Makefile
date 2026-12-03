.DEFAULT_GOAL := help
export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)

.PHONY: help scan ci check fmt

help: ## List targets
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'

scan: ## Scan every host in domains.csv; writes reports/report.{csv,html}
	docker compose run --rm --build scanner

ci: ## Run the full CI suite in Docker (what GitHub Actions runs)
	docker compose run --rm --build ci

check: ## Run the CI suite on the host through uv (needs OpenSSL >= 3.5, gitleaks, actionlint, shellcheck)
	uv run --frozen sh scripts/check.sh

fmt: ## Auto-fix formatting and lint issues
	uv run --frozen ruff format .
	uv run --frozen ruff check --fix .
