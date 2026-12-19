# R7: Dependency trust score

**Owner:** Workstream 2 · **Status:** implemented in depfw; evaluation harness ready; historic incident cases not yet collected (Tier 2, 30 Dec – 2 Jan).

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
| Historic incidents | – | – | – | to do (Tier 2) |

## Observations so far

- The synthetic healthy package loses 20 points for `new-publisher`, because a co-maintainer listed since 4.0.0 publishes for the first time. In real projects maintainers take turns, so this signal may cause false alarms. A possible refinement: skip the penalty when the publisher was already a listed maintainer of earlier versions. To be measured on the real cases before changing.

## Known limitations

- Weights are expert judgement, not fitted to data (DESIGN D9). The evaluation is meant to check them, not to train them.
- Metadata snapshots for old incidents must be reconstructed from write-ups. Missing fields make the score look healthier than it was.
