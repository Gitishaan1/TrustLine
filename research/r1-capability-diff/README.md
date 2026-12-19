# R1: Package capability diffing

**Owner:** Workstream 2 · **Status:** implemented in depfw; evaluation harness ready; datasets not yet run (Tier 2, 30 Dec – 2 Jan).

## Question

Can we catch a malicious package update by comparing what the new version *can do* with what the previous version could do, instead of judging each version on its own?

Real compromises (event-stream 3.3.6, ua-parser-js 0.7.29) looked like this: a small update to a trusted package suddenly gained install scripts, network calls or credential reads. Absolute rules ("network access = bad") would flag `requests`. The *change* is the signal.

## Method

The code is part of the firewall, because depfw runs it on every download:

| Part | File |
|---|---|
| Scanner (archive in memory, never executed; per-language regex rules) | [`dependency-firewall/depfw/capabilities.py`](../../dependency-firewall/depfw/capabilities.py) |
| Diff against the previous version, quarantine decision | `Firewall._capdiff_findings()` in [`dependency-firewall/depfw/firewall.py`](../../dependency-firewall/depfw/firewall.py) |
| Which added capabilities cause quarantine | `capability_diff.quarantine_on` in [`policy.yaml`](../../dependency-firewall/policy/policy.yaml) |
| Unit tests | [`dependency-firewall/tests/test_capabilities.py`](../../dependency-firewall/tests/test_capabilities.py) |

Capabilities: `network`, `process_exec`, `filesystem_write`, `env_access`, `dynamic_code`, `credential_access`, `obfuscation`, `install_hook`, `startup_hook` (`.pth` files), `native_binary`.

Decision rule:
- previous version exists → **flagged** if the new version adds one of `install_hook, startup_hook, credential_access, obfuscation, native_binary`;
- no previous version → **flagged** if it has `install_hook, startup_hook, credential_access` or `obfuscation`.

## Evaluation plan

| Metric | Definition |
|---|---|
| Precision | flagged malicious / all flagged |
| Recall | flagged malicious / all malicious |
| False-positive rate | flagged benign / all benign |

- **Malicious set:** versions listed in a public collection of known malicious packages (for example the OpenSSF malicious-packages dataset), each paired with its previous version where one exists. Samples are **referenced by ID, not redistributed**, and handled only inside the isolated lab, never installed or executed.
- **Benign set:** consecutive version pairs of popular packages (top packages from `depfw/data/popular_*.txt`).
- **Run:** `evaluate.py` with a manifest of labelled pairs. It uses exactly the decision rule above, read from `policy.yaml`.

```bash
python research/r1-capability-diff/evaluate.py manifest.json --out results.json
python research/r1-capability-diff/evaluate.py --demo      # 4 synthetic, harmless pairs
```

Manifest format: see the docstring at the top of [`evaluate.py`](evaluate.py).

## Results

| Run | Pairs | Precision | Recall | FPR | Notes |
|---|---|---|---|---|---|
| Demo (synthetic, 19 Dec 2026) | 4 | 1.0 | 1.0 | 0.0 | Proves the harness runs; **not a result** |
| Malicious vs popular datasets | – | – | – | – | to do (Tier 2) |

## Known limitations

- Regex rules over source text, not program analysis: string building or dynamic imports can evade them (DESIGN D8).
- Wheels for different platforms are compared against the union of the previous version's files.
- Payloads fetched at run time leave no trace in the archive.
