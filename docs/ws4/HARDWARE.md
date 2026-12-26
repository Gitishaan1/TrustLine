# Minimum hardware (laptops and shared VM)

Guide 5.9: every component must start in under two minutes on a laptop with 8 GB of free RAM.

| | Minimum | Recommended | Notes |
|---|---|---|---|
| CPU | 4 cores | 6–8 cores | Apple Silicon and x86-64 both work (Zot image is chosen per CPU type automatically) |
| RAM given to Docker | **6 GB** (WS4 + one other workstream) | **8 GB** (whole lab) / 16 GB on the shared VM | Docker Desktop → Settings → Resources |
| Free disk | 30 GB | 60 GB | images, kind node, SBOMs |
| OS | macOS 13+, Ubuntu 22.04+, Windows 11 + WSL2 (Ubuntu) | | Windows: run everything inside WSL2 |
| Network | internet for the first `make up` (image and Kyverno downloads) | | the attack network never has internet |

## Measured WS4 footprint (estimates, measure again on your machine with `docker stats`)

| Part | RAM (approx.) | First start | Later starts |
|---|---|---|---|
| registry-guard + Zot + decision-reporter | ~250 MB | < 1 min (image build) | ~10 s |
| kind node + Kyverno (3 controllers) | ~1.5–2 GB | 2–3 min (node image + Kyverno download) | ~60–90 s |
| Optional Rekor profile | ~700 MB | ~2 min | ~30 s |

The cluster is the only WS4 part that can exceed two minutes on a first start, because of the downloads. That is why it can be skipped: `WITH_CLUSTER=0 make up` starts containers only. Later starts are under two minutes.

## Tips for 8 GB laptops
- `WITH_CLUSTER=0 make up` when you work on non-cluster parts.
- `make up-ws4 up-ws5` to start only what you need.
- Close the Docker Desktop dashboard and browser tabs during `make up`.
- Apple Silicon: R3 real rebuilds use `linux/amd64` by default (emulated, slower). Set `R3_PLATFORM=linux/arm64` on both builders for speed.
