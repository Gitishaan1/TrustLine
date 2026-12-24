# infra/ (WS4) — the lab

Networks, keys, cluster, blocklist hooks, status and safety checks, shared-VM provisioning. Everything is driven from the root [`Makefile`](../Makefile) (`make help`).
Start here: [docs/ws4/README.md](../docs/ws4/README.md). Settings: [`.env.example`](.env.example) → `make env`.
Response hooks for the kill switch: `scripts/block-digest.sh`, `scripts/unblock-digest.sh` ([INTERFACE.md §5](../docs/ws4/INTERFACE.md)).
