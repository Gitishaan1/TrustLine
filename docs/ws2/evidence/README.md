# WS2 evidence

Saved outputs that show depfw works (guide section 9, definition of done).

| File | What | How to reproduce |
|---|---|---|
| `test-results.xml` | JUnit results of the full test suite (128 tests, offline) | `make test-ws2`, or `cd dependency-firewall && pytest --junitxml=../docs/ws2/evidence/test-results.xml` |
| `test-run.txt` | Console output of the same run | `pytest -q` |
| `port-smoke-test.txt` | depfw on real sockets: the four contract ports, `/health`, the guide 5.8 hooks, auth refusal | `depfw serve`, then the `curl` commands in the file |

All runs on 19 Dec 2026, on a developer laptop (Windows, Python 3.13), before the Docker image was built.
