# =============================================================================
# TrustLine - root Makefile  (owned by WS4, guide 5.1 and 5.9)
#
#   make up        start the WHOLE lab: networks, every workstream, cluster
#   make down      stop everything (KEEP_CLUSTER=1 keeps the Kubernetes cluster)
#   make status    health of every service and of the cluster
#   make help      all targets
#
# Each workstream owns <its folder>/docker-compose.yml; infra/scripts/compose.sh
# knows which files belong to which workstream. Nothing here needs editing when a
# workstream publishes its compose file: make up-wsN picks it up automatically.
# Works with GNU Make 3.81 (macOS) and 4.x (Linux).
# =============================================================================
SHELL := /bin/bash
# Pinned CLIs from "make tools" (infra/.bin) are a fallback after system ones.
export PATH := $(PATH):$(CURDIR)/infra/.bin
.DEFAULT_GOAL := help

# Order matters: registry first (images), control plane second (everyone sends events to it).
WS_UP_ORDER   := 4 5 2 1 6 3
WS_DOWN_ORDER := 3 6 1 2 5 4
VENV          := infra/.venv-ws4
WS4_TESTS     := evidence/tests registry-admission/registry-guard/tests registry-admission/decision-reporter/tests \
                 infra/tests research/r3-reproducible-builds/tests

.PHONY: help tools env prereqs networks keys up down status clean \
        cluster-up cluster-down policies block unblock evidence \
        test-ws4 test-policies test-admission verify-isolation examples r3-demo logs-ws4

help: ## show this list
	@echo "TrustLine lab - make targets"
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'
	@echo "  up-wsN / down-wsN  start / stop one workstream (N = 1..6)"

# ---------------------------------------------------------------- the whole lab
up: env networks $(addprefix up-ws,$(WS_UP_ORDER)) ## start the whole lab (WITH_CLUSTER=0: containers only)
	@bash infra/scripts/lab-status.sh

down: $(addprefix down-ws,$(WS_DOWN_ORDER)) ## stop the whole lab (KEEP_CLUSTER=1 keeps the cluster)
	@if [ "$(KEEP_CLUSTER)" != "1" ]; then bash infra/scripts/cluster-down.sh; fi

status: ## health of every service and of the cluster
	@bash infra/scripts/lab-status.sh

clean: down ## stop everything AND delete WS4 data volumes and generated files (keys are kept)
	@docker compose -p trustline-ws4-registry-admission -f registry-admission/docker-compose.yml \
	  --env-file $$( [ -f infra/.env ] && echo infra/.env || echo infra/.env.example ) down -v --remove-orphans || true
	@rm -rf infra/.generated
	@docker network rm trustline-attack trustline-lab >/dev/null 2>&1 || true
	@echo "[ws4] cleaned (infra/.secrets and evidence/keys were NOT touched)"

# ---------------------------------------------------------------- setup
env: ## create infra/.env from infra/.env.example (only if missing)
	@if [ ! -f infra/.env ]; then cp infra/.env.example infra/.env; echo "[ws4] created infra/.env - lab placeholders, edit if needed"; fi

tools: ## download pinned kind, cosign, syft, kyverno CLIs into infra/.bin (checksum-verified)
	@bash infra/scripts/install-tools.sh

prereqs: ## check tools, Docker memory, port 5000, /etc/hosts
	@bash infra/scripts/check-prereqs.sh

networks: ## create the Docker networks trustline-lab and trustline-attack (isolated)
	@bash infra/scripts/create-networks.sh

keys: env ## create the lab signing keys (public key -> evidence/keys/cosign.pub)
	@bash infra/scripts/gen-lab-keys.sh

# ---------------------------------------------------------------- workstreams
# WS4 has extra steps: registry password file before, cluster after.
up-ws4: env networks
	@bash registry-admission/scripts/prepare.sh
	@bash infra/scripts/compose.sh up 4
	@bash -c '. infra/scripts/lib.sh; load_env; \
	  if [ "$${WITH_CLUSTER:-1}" = "1" ]; then bash infra/scripts/cluster-up.sh; \
	  else log "WITH_CLUSTER=0: no Kubernetes cluster started"; fi'

down-ws4:
	@bash infra/scripts/compose.sh down 4

# up-ws1 ... up-ws6 (except 4) are all the same: start that workstream's compose files.
define WS_TARGETS
.PHONY: up-ws$(1) down-ws$(1)
up-ws$(1): networks
	@bash infra/scripts/compose.sh up $(1)
down-ws$(1):
	@bash infra/scripts/compose.sh down $(1)
endef
$(foreach n,1 2 3 5 6,$(eval $(call WS_TARGETS,$(n))))
.PHONY: up-ws4 down-ws4

logs-ws4: ## last log lines of the WS4 containers
	@bash infra/scripts/compose.sh logs 4

# ---------------------------------------------------------------- cluster and policies
cluster-up: env ## create the kind cluster, install Kyverno, apply policies
	@bash infra/scripts/cluster-up.sh

cluster-down: ## delete the kind cluster
	@bash infra/scripts/cluster-down.sh

policies: ## (re)render and apply the admission policies (after key rotation, policy edits)
	@bash infra/scripts/apply-policies.sh

block: ## block an image digest:   make block DIGEST=sha256:... [REASON="..."]
	@test -n "$(DIGEST)" || { echo "usage: make block DIGEST=sha256:... [REASON=...]"; exit 2; }
	@bash infra/scripts/block-digest.sh "$(DIGEST)" --reason "$(REASON)"

unblock: ## unblock an image digest: make unblock DIGEST=sha256:...
	@test -n "$(DIGEST)" || { echo "usage: make unblock DIGEST=sha256:..."; exit 2; }
	@bash infra/scripts/unblock-digest.sh "$(DIGEST)" --reason "$(REASON)"

evidence: ## sign + attest one image: make evidence IMAGE=registry:5000/vulnmart/api@sha256:...
	@test -n "$(IMAGE)" || { echo "usage: make evidence IMAGE=registry:5000/<repo>@sha256:..."; exit 2; }
	@bash evidence/sign-and-attest.sh "$(IMAGE)"

# ---------------------------------------------------------------- tests and evidence
$(VENV)/.installed: infra/requirements-dev.txt registry-admission/registry-guard/requirements.txt registry-admission/decision-reporter/requirements.txt
	@python3 -m venv $(VENV)
	@$(VENV)/bin/pip install -q -r infra/requirements-dev.txt
	@touch $@

test-ws4: $(VENV)/.installed ## run all WS4 automated tests (saved to docs/ws4/evidence/test-results.txt)
	@mkdir -p docs/ws4/evidence
	@# The saved copy shows <repo> instead of this machine's folder (no personal paths in git).
	@set -o pipefail; $(VENV)/bin/python -m pytest -p no:cacheprovider -v $(WS4_TESTS) 2>&1 | \
	  tee >(sed "s#$(CURDIR)#<repo>#g" > docs/ws4/evidence/test-results.txt)

test-policies: ## offline Kyverno CLI tests of the admission rules (needs the kyverno CLI)
	@PATH="$$PATH:$(CURDIR)/infra/.bin"; kyverno test policies/admission/tests

test-admission: ## live admission test on the cluster (SIGNED_IMAGE=... for the allow path)
	@bash infra/scripts/admission-smoke-test.sh

verify-isolation: ## prove the attack network has no internet and no route to the lab
	@bash infra/scripts/verify-attack-isolation.sh

examples: ## regenerate sample files for other workstreams in docs/ws4/examples/
	@PYTHONPATH=evidence python3 -m trustline_evidence examples --out docs/ws4/examples >/dev/null && echo "[ws4] docs/ws4/examples updated"

r3-demo: ## R3 reproducible-builds demo (R3_MODE=--synthetic works without Docker)
	@bash research/r3-reproducible-builds/demo.sh $(R3_MODE)
