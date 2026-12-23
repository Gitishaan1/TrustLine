# Workstream 2: dependency firewall.
#
# Works from this folder (`make up-ws2`) and when workstream 4's root Makefile does
# `include dependency-firewall/Makefile` (guide 5.9), because every path is relative
# to this file's own folder.
#
#   make up-ws2       build and start depfw (creates .env and the trustline-lab network if missing)
#   make down-ws2     stop it (data volume is kept)
#   make status-ws2   container state + health check
#   make logs-ws2     follow the logs
#   make test-ws2     run the test suite and save the results in docs/ws2/evidence/

WS2_DIR := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
WS2_COMPOSE := docker compose -f $(WS2_DIR)/docker-compose.yml --project-directory $(WS2_DIR)
WS2_PYTHON ?= python
WS2_EVIDENCE := $(WS2_DIR)/../docs/ws2/evidence

.PHONY: up-ws2 down-ws2 status-ws2 logs-ws2 test-ws2

up-ws2: $(WS2_DIR)/.env
	docker network inspect trustline-lab >/dev/null 2>&1 || docker network create trustline-lab
	$(WS2_COMPOSE) up -d --build

down-ws2:
	$(WS2_COMPOSE) down

status-ws2:
	$(WS2_COMPOSE) ps
	curl -fsS http://127.0.0.1:8100/health

logs-ws2:
	$(WS2_COMPOSE) logs -f --tail=100

test-ws2:
	mkdir -p $(WS2_EVIDENCE)
	cd $(WS2_DIR) && $(WS2_PYTHON) -m pytest -q --junitxml=../docs/ws2/evidence/test-results.xml

# First run only: .env from .env.example with a freshly generated admin token.
$(WS2_DIR)/.env:
	@echo "creating $@ from .env.example with a random DEPFW_ADMIN_TOKEN"
	@sed "s/^DEPFW_ADMIN_TOKEN=.*/DEPFW_ADMIN_TOKEN=$$($(WS2_PYTHON) -c 'import secrets; print(secrets.token_urlsafe(32))')/" \
		$(WS2_DIR)/.env.example > $@
