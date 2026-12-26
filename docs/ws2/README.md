# Workstream 2: Dependency Firewall & Package Security

**Component:** `depfw`, in [`/dependency-firewall`](../../dependency-firewall/)
**Research:** [`/research/r1-capability-diff`](../../research/r1-capability-diff/), [`/research/r7-trust-score`](../../research/r7-trust-score/)
**PR reviewer:** WS3 (guide 5.1)

depfw is the checkpoint every library download must pass. It proxies PyPI, npm and Go modules, decides allow / quarantine / block for each package version, and reports every decision to the control plane.

## Documents

| File | For | Contents |
|---|---|---|
| [HOW_IT_WORKS.md](HOW_IT_WORKS.md) | everyone | Half a page, plain language |
| [INTERFACE.md](INTERFACE.md) | other workstreams | Ports, endpoints, hooks, event formats, configuration |
| [ATTACK_SURFACE.md](ATTACK_SURFACE.md) | WS6, reviewers | How depfw could be attacked or bypassed, and how to trigger each control |
| [DESIGN.md](DESIGN.md) | reviewers, viva | Threat model, design decisions, viva preparation |
| [examples/](examples/) | integrators | Real sample events, hook responses, client configs, example calls |
| [evidence/](evidence/) | graders | Saved test results |
| [component README](../../dependency-firewall/README.md) | developers | Full feature list, configuration, R1/R7 details, limitations |

## Quick start

```bash
cd dependency-firewall
make up-ws2          # build + start; creates .env with a random admin token on first run
make status-ws2      # container state + GET http://127.0.0.1:8100/health
make test-ws2        # run the tests and save results in docs/ws2/evidence/
make down-ws2
```

Without Docker or make:

```bash
cd dependency-firewall
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[test]"
pytest -q
DEPFW_ADMIN_TOKEN=<random> depfw serve            # listens on 8100-8103
```

## Shared contracts this component implements

| Guide section | What | Where |
|---|---|---|
| 5.3 ports | 8100 admin, 8101 PyPI, 8102 npm, 8103 Go | `depfw/server.py`, `docker-compose.yml` |
| 5.4 identifiers | purl for every package | `depfw/purl.py` |
| 5.5 finding format | suspicious results as findings | `depfw/contract.py` |
| 5.6 event envelope | `package_decision`, `finding` | `depfw/contract.py`, `depfw/events.py` |
| 5.7 `/health` | health endpoint | `depfw/api.py` |
| 5.8 response hooks | `/admin/quarantine`, `/admin/release` | `depfw/api.py` |
| 5.9 config | `make up-ws2`/`down-ws2`, `.env.example`, shared variables | `Makefile`, `.env.example` |

## Status (19 Dec 2026)

| Item | State |
|---|---|
| Tier 1: proxies, decision engine, all five rules, admin API, events | done, tested |
| Contract alignment (ports, hooks, event and finding formats) | done, tested |
| R1 capability diffing, R7 trust score | implemented; evaluation harnesses ready, datasets not yet run |
| Docker image | Dockerfile and compose updated; not yet built on this branch |
| Integration with WS1 files | reads `internal_packages.txt` and `ground_truth.json` once WS1 publishes them |

Known limitations and future work: component README §12.
