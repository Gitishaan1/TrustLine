# The shared lab VM (always-on demo environment)

One Linux VM that runs the integrated lab for reviews, the final demo and the 50+ repeated validation runs (WS6). Laptops run the same `make up`. The VM simply stays on.

## 1. Machine
- Ubuntu Server 24.04 LTS (22.04 works), **4 vCPU, 16 GB RAM, 80 GB SSD** (minimum 8 GB RAM: see [HARDWARE.md](HARDWARE.md)).
- Private network or VPN only. **Never** expose ports 5000, 3003, 6443 or any lab service to the internet. Only SSH (key-based, no passwords) is reachable.
- One Linux user per team member (individual accounts, as in guide section 8), all in the `docker` group. Shared admin tasks via `sudo`.

## 2. Setup (one time, about 15 minutes)
```bash
git clone <team repository> trustline && cd trustline
sudo bash infra/shared-vm/provision.sh          # add --k3s to use k3s instead of kind
sudo usermod -aG docker "$USER" && newgrp docker
make env                     # then edit infra/.env: set real lab passwords (never commit)
make keys
make up
make verify-isolation        # must say RESULT: isolated
make test-admission
```
`provision.sh` installs pinned versions of Docker, kind, kubectl, cosign, syft and the kyverno CLI, and checks every download against its published SHA-256. It adds `127.0.0.1 registry` to `/etc/hosts`, marks `registry:5000` as an HTTP registry for Docker, and installs the attack-network firewall as a boot service. With `--k3s` it also installs k3s with `infra/k3s/registries.yaml` (then set `CLUSTER_DRIVER=k3s` in `infra/.env`).

## 3. Two layers of attack isolation
1. `trustline-attack` is a Docker `--internal` network: no default route, no NAT, and it is separate from `trustline-lab`.
2. `infra/shared-vm/attack-network-firewall.sh` (systemd unit `trustline-attack-firewall`) adds iptables chains. Traffic from the attack subnet may only go to the attack subnet, can never reach the VM itself, and every drop is logged with prefix `TL-ATTACK-DROP`. View the drops: `sudo journalctl -k | grep TL-ATTACK`.

Check both layers at any time with `make verify-isolation`. The report goes to `docs/ws4/evidence/`. Run it after every change to networks or compose files, and before every attack session.

## 4. Operating rules
- `main` is deployed on the VM: `git pull && make up` (only merged, reviewed code).
- Personal experiments happen on laptops, not on the VM.
- Before a review meeting: `make down && make clean && make up` from a clean state, then `make status`.
- Backups: the lab holds only rebuildable, fake data. Back up `infra/.env` and `infra/.secrets/` to the team's password manager, never to git.
- Logs and evidence: copy test reports from `docs/ws4/evidence/` into the repo through a pull request.

## 5. Who may do what

| Action | Who |
|---|---|
| `make up` / `make down` / `make status` | everyone |
| Push to `registry:5000` | CI (`ci-pusher`), WS3/WS4 for tests |
| `block-digest.sh` / `unblock-digest.sh` | WS6 kill switch, WS4 |
| `rotate-lab-keys.sh`, changing `infra/.env`, `sudo` | WS4 + team lead |
| Attack simulations | WS6, only on `trustline-attack`, after `make verify-isolation` passes |
