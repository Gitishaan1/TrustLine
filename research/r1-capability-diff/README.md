# R1: Package capability diffing

**Owner:** Workstream 2 · **Status:** implemented in depfw; benign half measured on real releases (24 Dec 2026, FPR 1.4%); malicious half to run inside the isolated lab.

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
| **Benign: real popular releases (24 Dec 2026)** | 207 | – | – | **0.014** (3/207) | 40 npm + 29 PyPI packages, last 3 consecutive pairs each. [`results.benign.json`](results.benign.json) |
| Malicious dataset | – | – | – | – | to do, **inside the isolated lab only** (see below) |

Precision and recall need the malicious half; the benign run alone measures only the false-positive rate.

### Benign run (real data, 24 Dec 2026)

```bash
python research/r1-capability-diff/fetch_benign.py OUT_DIR          # downloads real archives, checks registry hashes
python research/r1-capability-diff/evaluate.py OUT_DIR/manifest.json --out results.benign.json
```

[`fetch_benign.py`](fetch_benign.py) takes the first 40 npm and 30 PyPI names from depfw's popular lists and
downloads their last 4 stable releases from the public registries. Every archive is checked against the hash
the registry publishes. The archives are only read by the scanner and are not committed (re-download them with the
command above). `pydantic-core` was skipped (no comparable sdist or pure wheel).

The 3 false positives, and why:

| Pair | Flagged for | What really changed | Verdict |
|---|---|---|---|
| npm `bcrypt` 5.1.1 → 6.0.0 | `native_binary` | 6.0.0 started shipping prebuilt `.node` binaries in `prebuilds/` | Real change; a human review is reasonable |
| PyPI `charset-normalizer` 3.5.2 → 3.5.3 | `install_hook` | `setup.py` gained a `cmdclass` build hook (`_build_hook/pgo.py`) | Real change; reasonable to review |
| PyPI `rsa` 4.8 → 4.9 | `credential_access`, `install_hook` | the generated `setup.py` embeds the README as `long_description`; a credential regex matched that text | **True false positive**: the regex matches inside string literals |

Fix to consider (future work): skip `credential_access` matches inside the `long_description` string of `setup.py`.

### Malicious half: lab-only procedure

Real malicious samples are handled only inside the isolated lab (guide section 10), never on a laptop.
On the lab machine, on the `trustline-attack` network:

1. Get samples from a public collection, for example the Datadog
   [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
   (password-protected zips). Do not unzip them to disk outside the lab, never install or run them,
   and do not commit them (reference by ID only).
2. For each sample, pair it with the package's previous benign version where one exists (`old`), otherwise `null`.
3. Write a manifest with `"label": "malicious"`, merge it with the benign manifest, and run `evaluate.py` once
   on the combined file to get precision, recall and FPR together.

## Known limitations

- Regex rules over source text, not program analysis: string building or dynamic imports can evade them (DESIGN D8).
- Wheels for different platforms are compared against the union of the previous version's files.
- Payloads fetched at run time leave no trace in the archive.
