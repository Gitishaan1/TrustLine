# evidence/keys/ — public keys only

| File | What it is |
|---|---|
| `cosign.pub` | The lab **public** key. The admission policy uses it to check signatures. Created by `make keys` (`infra/scripts/gen-lab-keys.sh`). Commit it. |
| `builder-a.pub`, `builder-b.pub` | R3 independent builder keys (`gen-lab-keys.sh --builders`). |
| `previous/cosign.pub` | Only while a planned key rotation is in progress: the old key, still accepted (see `docs/ws4/KEY_ROTATION.md`). |
| `retired/` | History of retired public keys (safe to commit). |

The **private** keys live in `infra/.secrets/` (git-ignored) or in CI secrets. They are never stored here, and `evidence/.gitignore` refuses `*.key` files in this folder.
