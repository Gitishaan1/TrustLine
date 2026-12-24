# WS2 evidence

Saved outputs that show depfw works (guide section 9, definition of done).

| File | What | How to reproduce |
|---|---|---|
| `test-results.xml` | JUnit results of the full test suite (128 tests, offline) | `make test-ws2`, or `cd dependency-firewall && pytest --junitxml=../docs/ws2/evidence/test-results.xml` |
| `test-run.txt` | Console output of the same run | `pytest -q` |
| `port-smoke-test.txt` | depfw on real sockets: the four contract ports, `/health`, the guide 5.8 hooks, auth refusal | `depfw serve`, then the `curl` commands in the file |
| `docker-smoke-test.txt` | depfw **in Docker** (24 Dec 2026): `up-ws2` (built and started in 51 s), contract ports, `/health`, 5.8 hooks and a quarantine that survives a restart, real `pip download` through the PyPI proxy, real npm/Go metadata, typosquat (`loadash`) and cooldown (`typescript@7.1.2`) on real registry data, container hardening, `down-ws2` / `up-ws2` | `make up-ws2`, then the commands in the file |
| `../../../research/r1-capability-diff/results.benign.json` | R1 on 207 real consecutive releases of popular packages: FPR 0.014 | see the R1 README |
| `../../../research/r7-trust-score/results.real.json` | R7 on 7 real historic npm incidents and 343 real releases | see the R7 README |

Unit-test and port runs: 19 Dec 2026, developer laptop (Windows, Python 3.13).
Docker and real-data runs: 24 Dec 2026, same laptop, Docker Desktop 29.10.2. `make` was not installed, so the
commands of the `up-ws2` / `down-ws2` targets were run by hand, exactly as the Makefile writes them.
