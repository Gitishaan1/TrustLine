# attack-lab (WS6)

The framework that runs safe attack simulations against TrustLine and records,
automatically, whether each one was **prevented, detected, missed or errored**.
Phase 1: the machinery and a self-test (A00). Phase 2 (started): all 28 attack cards, a fake public registry, and the first four real attacks (A01 to A04, dependency attacks) tested against WS2's real firewall.

## Quick start

    pip install -r requirements.txt
    export TRUSTLINE_LAB=1                       # your confirmation that you are in the lab
    python mock/mock_control_plane.py &          # stand-in for WS5 (port 8000)
    python listener/listener.py &                # the harmless attacker server (port 9999)

    python run_attack.py list
    python run_attack.py run A00 --mode baseline                 # -> MISSED
    python run_attack.py run A00 --param simulate=detect         # -> DETECTED
    python run_attack.py run A00 --param simulate=prevent        # -> PREVENTED
    python run_attack.py summary
    python run_attack.py export --out results/summary.csv
    python -m pytest -q                                          # 56 tests (the 6 firewall tests need DEPFW_BIN and DEPFW_DIR)

## How it fits together

| Part | File | Job |
|---|---|---|
| Settings | framework/config.py | Reads environment variables (API URL, token, listener URL, allowed hosts). |
| Safety guard | framework/safety.py | Every network call and command goes through it. Refuses anything outside the lab and logs every decision to results/audit.log. |
| Attack card | cards/*.yaml, framework/card.py | The attack described as data, checked when loaded. |
| Attack module | attacks/*.py, framework/attack_base.py | The code of one attack: setup, run, cleanup. |
| Listener | listener/listener.py | Receives the one "beacon" request a payload sends to prove it ran. |
| Event client | framework/events.py | Sends attack_run events in the agreed envelope; reads defenders' events back; keeps an outbox if the API is down. |
| Runner | framework/runner.py | Runs one attack and decides the outcome. |
| Results | framework/results.py | runs.jsonl, per-run JSON files, CSV export. |
| Mock control plane | mock/mock_control_plane.py | Lets you work before WS5's real API exists. |

## How a run is judged

1. The runner sends an `attack_run` "started" event and runs the attack.
2. It checks the payload evidence: marker file `/tmp/trustline-marker-<id>` and/or a beacon at the listener.
3. It waits (card's `timeout_seconds`) for an event from a defender that matches the card's `detection.match`.
4. Outcome:

| Payload ran? | Defender reported? | Outcome |
|---|---|---|
| no | (any) | **prevented** |
| yes | yes | **detected** |
| yes | no | **missed** |
| attack crashed, or evidence could not be read, or control plane unreachable | | **errored** (does not count) |

Two honesty rules built in:
* **Baseline first.** `--mode baseline` runs the attack against an unprotected target. A "prevented" result is marked `prevention_verified: false` until a baseline run has shown the attack really works without defences.
* **No guessing.** If the payload ran but the control plane could not be asked, the run is `errored`, never `missed`.

## Adding a real attack (for example A03)

1. Copy `cards/_template.yaml` to `cards/A03_install_script.yaml`; fill it in (the loader rejects mistakes).
2. Copy `attacks/_template_attack.py` to `attacks/a03_install_script.py`; write `run()`.
3. Put the payload in with `ctx.shell_payload()` / `ctx.python_payload()`; use `ctx.http()` and `ctx.run_cmd()` for everything else; put `ctx.tag("name")` into names you create so a defender's alert can be tied to this run.
4. `python run_attack.py validate`, then run it in `--mode baseline` until it reports MISSED (the attack works), then in protected mode.

## Contract change requests to send to the team lead (that is you) and WS5

1. **New subject type `attack`** for `attack_run` events (the guide lists artifact, package, commit, build only).
2. **New endpoint `GET /api/v1/events?since=&event_type=&producer=`** on the control plane. The runner needs it to read defenders' events back. (The guide only lists `GET /findings`, which cannot return policy_decision, package_decision or runtime_alert events.)
3. Defenders should put an identifier from the attack (package name, branch, commit message) into their event so the card's `payload_contains` rule can match it; otherwise cards fall back to `subject_contains` or `producer_prefix`.

If WS5 builds the endpoint differently, change `EventClient.fetch_events()`. It is the only place that knows.

## Known limits (state these in the report)

* Event timestamps have whole-second precision, so time-to-detect is accurate to about one second.
* The guard resolves a host name and then the HTTP library resolves it again; a malicious DNS change in between is theoretically possible. Acceptable in a closed lab.
* The marker file is only visible when the target runs on the same machine as the runner. Inside a container, the beacon is the evidence.
* `docker-compose.yml` was written but not run in the sandbox it was built in. Test `make up-ws6` on your VM.

## Phase 2: dependency attacks (A01 to A04)

    python run_attack.py list                   # ready = has a script, todo = card only (A05 to A28)
    DEPFW_DIR=<TrustLine>/dependency-firewall DEPFW_BIN=<venv>/bin/depfw \
      ./testenv/with_lab.sh python3 run_attack.py run A03 --mode baseline
    ... and the same with --mode protected

`testenv/with_lab.sh` starts the fake public registry (port 9100), the listener (9999), the mock control
plane (8000) and, if you give it the two paths, WS2's real firewall (8100 to 8103) pointed at the fake
registry (policy in `testenv/depfw-policy.yaml`), runs ONE command, then stops everything.

How the attacks work: a harmless test package (setup.py carries the standard payload) is published to the
fake registry only, never to the real PyPI. `pip install` then runs against the fake registry directly
(baseline) or through the firewall (protected). The payload runs only if pip builds the package.

Cards: `cards/A01` to `A04` are complete. `A05` to `A28` were generated from the attack plan; their
detection rules are drafts (see the `notes` line) until the defending component exists.

Detection rules can use `payload_exclude: {decision: [allow]}` so that a harmless "allow" decision is
not mistaken for a detection.

### Findings about WS2's firewall found by these runs
1. **Capability diff (R1) acts at download time, not when pip lists versions.** pip therefore sees the bad
   version, tries to download it, gets HTTP 403 and FAILS, instead of quietly installing the older good
   version as WS2's HOW_IT_WORKS suggests. Safe (the attack is stopped) but it breaks the build.
   Rules that act at list time (cooldown, deny list, typosquat) do make pip fall back, as documented
   (try A04 with `--param age_days=2`).
2. **`/api/evaluate` says "allow" for a package that the real download path then quarantines**
   (A03, "first version seen has install_hook"), because the deeper check only runs on download.
   Do not rely on evaluate as the final answer; use the event log.
3. The `package_decision` log contains both the quick "allow" and the later "quarantine" for the same
   package, so detection rules must exclude "allow".
