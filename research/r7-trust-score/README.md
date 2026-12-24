# R7: Dependency trust score

**Owner:** Workstream 2 · **Status:** implemented in depfw; evaluated on 7 real historic npm incidents and 343 real normal releases (24 Dec 2026).

## Question

Can a transparent 0–100 score, built only from public registry metadata, tell compromised releases apart from normal ones, and explain *why* for every point?

## Method

The score is part of the firewall: depfw computes it for every version it evaluates, and quarantines below 50 and blocks below 20.

| Part | File |
|---|---|
| Score and signals | [`dependency-firewall/depfw/trust.py`](../../dependency-firewall/depfw/trust.py) |
| Thresholds | `trust.quarantine_below` / `block_below` in [`policy.yaml`](../../dependency-firewall/policy/policy.yaml) |
| Unit tests | `test_trust_*` in [`dependency-firewall/tests/test_checks.py`](../../dependency-firewall/tests/test_checks.py) |

Start at 100 and add the points for each signal: new package (−25) / young package (−10), few releases (−10), single maintainer (−5), new publisher (−20), dormant revival after more than 2 years (−15), no repository (−10), install scripts (−15), sdist only (−5), provenance (+10), typosquat (−40), risky capability diff (−30), known vulnerabilities (−10 each, at most −30). The full table and reasons are in the component README §7.

## Evaluation plan

- **Malicious cases:** historic incidents from public write-ups (for example event-stream, ua-parser-js, coa, rc, ctx, node-ipc). For each, record the registry metadata **as it was when the bad version was published**: versions, publish times, publisher, maintainers, install scripts, repository link.
- **Benign cases:** the same packages' normal releases, plus releases of popular packages over the same period.
- **Run:** `evaluate.py` computes depfw's score with the clock set to each snapshot time, then reports how many malicious cases fall below each threshold and how many benign ones do (false alarms).

```bash
python research/r7-trust-score/evaluate.py cases.json --out results.json
python research/r7-trust-score/evaluate.py --demo     # cases.example.json: 3 SYNTHETIC cases
```

Case format: see the docstring at the top of [`evaluate.py`](evaluate.py). Every case must name its `source`.

## Results

| Run | Cases | Malicious < 50 | Benign < 50 | Notes |
|---|---|---|---|---|
| Demo (synthetic, 19 Dec 2026) | 3 | 2/2 | 0/1 | Proves the harness runs; **not a result** |
| **Historic incidents, real npm history (24 Dec 2026)** | 350 | **0/7** | **0/343** | Mean score: malicious 85.0, benign 98.6. [`results.real.json`](results.real.json) |

### Real-data run (24 Dec 2026)

```bash
python research/r7-trust-score/build_cases.py --out cases.real.json    # downloads public npm metadata
python research/r7-trust-score/evaluate.py cases.real.json --out results.real.json
```

[`build_cases.py`](build_cases.py) rebuilds each package's registry history as it was on the day of the release
under test, from public npm metadata. npm removed the malicious versions but kept their publish times; for those
versions only facts confirmed by the GitHub advisory or the original issue were added (see `INCIDENTS` in the script).
Unconfirmed fields stay empty, which can only make a score look healthier. `cases.real.json` (11 MB) is not committed;
the command above rebuilds it.

- **Malicious (7):** event-stream 3.3.6, ua-parser-js 0.7.29, coa 2.0.3, rc 1.2.9, node-ipc 10.1.1,
  colors 1.4.44-liberty-2, faker 6.6.6. The first malicious version of each incident.
- **Benign (343):** the last normal release of each of those packages, plus every stable release of 15 popular
  npm packages published in 2020–2023.

| Incident | Score | Deductions | Why it was not caught |
|---|---|---|---|
| rc 1.2.9 | 65 | single-maintainer −5, install-scripts −15, dormant-revival −15 | Strongest signals present, still above 50 |
| coa 2.0.3 | 70 | install-scripts −15, dormant-revival −15 | Same |
| ua-parser-js 0.7.29 | 80 | single-maintainer −5, install-scripts −15 | Account takeover: same publisher name, active package |
| colors 1.4.44-liberty-2 | 85 | dormant-revival −15 | Sabotage by the real maintainer |
| faker 6.6.6 | 95 | single-maintainer −5 | Sabotage by the real maintainer |
| event-stream 3.3.6 | 100 | none | The attacker published a harmless 3.3.5 four days earlier, so by 3.3.6 they were no longer a new publisher and the package was no longer dormant |
| node-ipc 10.1.1 | 100 | none | Protestware by the real maintainer; metadata looks normal |

| Threshold (score below) | Malicious caught | Benign false alarms |
|---|---|---|
| 50 (quarantine) | 0/7 | 0/343 |
| 80 | 2/7 | 0/343 |

## What the real data shows

- **On its own, the trust score does not stop these incidents.** The metadata signals are real (3 of the 4
  takeover cases, all but event-stream, gained an install script; coa and rc also came after 2+ years of silence),
  but the weights are too small to cross 50.
- **It is very quiet on normal releases:** 0 false alarms in 343, lowest benign score 80. There is room to raise
  weights or the threshold. Example: *install script added where the previous version had none* is the shared signal of
  ua-parser-js, coa and rc. In depfw that is R1's `install_hook` capability diff, which by itself quarantines the
  version and costs −30 in the score (a `high` capability-diff finding). This metadata-only evaluation does not include it.
- **Maintainer sabotage (node-ipc, colors, faker) is invisible to metadata**, as expected. Only content analysis
  (R1) or cooldown can help there.
- **The `new-publisher` signal fired on 10 of 343 benign releases** (maintainers taking turns), confirming the
  observation below. It never fired on a malicious case.
- The firewall's **cooldown rule** holds every new version for 7 days. That helps when an attack is caught fast
  (ua-parser-js's clean 0.7.30 came 4 hours after 0.7.29), not when it is not: event-stream 3.3.6 was published
  9 Sep 2018 and the public issue was opened 20 Nov 2018, 72 days later. Cooldown is a separate rule, not measured here.

Changing weights is a design decision: measure any change on this same data set (`evaluate.py` again) before
adopting it, so the 0/343 false-alarm figure stays honest.

## Observations so far

- The synthetic healthy package loses 20 points for `new-publisher`, because a co-maintainer listed since 4.0.0 publishes for the first time. In real projects maintainers take turns, so this signal may cause false alarms. A possible refinement: skip the penalty when the publisher was already a listed maintainer of earlier versions. To be measured on the real cases before changing.

## Known limitations

- Weights are expert judgement, not fitted to data (DESIGN D9). The evaluation is meant to check them, not to train them.
- Metadata snapshots for old incidents must be reconstructed from write-ups. Missing fields make the score look healthier than it was.
