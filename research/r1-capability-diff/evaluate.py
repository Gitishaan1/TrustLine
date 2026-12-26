"""R1 evaluation: precision and recall of package capability diffing on labelled package pairs.

Uses exactly the rules depfw applies at download time (depfw/firewall.py):
  * with a previous version: flagged if the new version ADDS a capability listed in
    policy.yaml `capability_diff.quarantine_on`;
  * without one (first version seen): flagged if it has one of FIRST_SEEN_RISKY.

Manifest: a JSON list, paths relative to the manifest file.
  [{"id": "npm-example-1.0.1", "label": "malicious" | "benign",
    "old": "pairs/example-1.0.0.tgz" | null, "new": "pairs/example-1.0.1.tgz",
    "source": "where the sample came from (dataset ID or URL)"}]

Usage:
  python evaluate.py manifest.json [--out results.json]
  python evaluate.py --demo            # synthetic, harmless pairs; shows the harness works
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DEPFW_DIR = HERE.parents[1] / "dependency-firewall"
sys.path.insert(0, str(DEPFW_DIR))

from depfw import capabilities  # noqa: E402
from depfw.firewall import FIRST_SEEN_RISKY  # noqa: E402


def quarantine_on_from_policy(path: Path = DEPFW_DIR / "policy" / "policy.yaml") -> set[str]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return set((raw.get("capability_diff") or {}).get("quarantine_on", []))


def flagged(old: dict | None, new: dict, quarantine_on: set[str]) -> list[str]:
    """The capabilities that make depfw quarantine this version (empty list = not flagged)."""
    if old is None:
        return sorted(FIRST_SEEN_RISKY & set(new["capabilities"]))
    return [c for c in capabilities.diff(old, new)["added"] if c in quarantine_on]


def scan(path: Path) -> dict:
    return capabilities.scan(path.read_bytes(), path.name).to_dict()


def ratio(a: int, b: int) -> float | None:
    return round(a / b, 3) if b else None


def evaluate(manifest: Path, quarantine_on: set[str]) -> dict:
    cases = json.loads(manifest.read_text(encoding="utf-8"))
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "errors": 0}
    rows = []
    for c in cases:
        row = {"id": c["id"], "label": c["label"], "source": c.get("source")}
        try:
            old = scan(manifest.parent / c["old"]) if c.get("old") else None
            new = scan(manifest.parent / c["new"])
        except (OSError, capabilities.ArchiveError) as e:
            counts["errors"] += 1
            rows.append({**row, "error": str(e)})
            continue
        why = flagged(old, new, quarantine_on)
        malicious = c["label"] == "malicious"
        outcome = {(True, True): "tp", (False, True): "fp", (False, False): "tn", (True, False): "fn"}[
            (malicious, bool(why))]
        counts[outcome] += 1
        rows.append({**row, "flagged": bool(why), "because": why, "outcome": outcome})
    precision = ratio(counts["tp"], counts["tp"] + counts["fp"])
    recall = ratio(counts["tp"], counts["tp"] + counts["fn"])
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision and recall else None
    return {"manifest": str(manifest), "cases": len(cases), **counts, "precision": precision,
            "recall": recall, "f1": f1, "false_positive_rate": ratio(counts["fp"], counts["fp"] + counts["tn"]),
            "quarantine_on": sorted(quarantine_on), "rows": rows}


# ------------------------------------------------------------------ demo data (harmless)
def _tgz(files: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for path, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def _pkg(name, version, scripts=None, code="module.exports = (a, b) => a + b;\n") -> bytes:
    return _tgz({"package/package.json": json.dumps({"name": name, "version": version, "scripts": scripts or {}}),
                 "package/index.js": code})


def build_demo(root: Path) -> Path:
    """Four synthetic npm pairs that mimic behaviour patterns only (nothing runs, nothing is sent)."""
    pairs = [
        ("demo-adds-postinstall", "malicious", _pkg("a", "1.0.0"),
         _pkg("a", "1.0.1", scripts={"postinstall": "node setup.js"})),
        ("demo-adds-credential-read", "malicious", _pkg("b", "2.0.0"),
         _pkg("b", "2.0.1", code="const t = require('fs').readFileSync(require('os').homedir() + '/.npmrc');\n")),
        ("demo-refactor", "benign", _pkg("c", "3.0.0"), _pkg("c", "3.0.1", code="module.exports = function add(a, b) { return a + b; };\n")),
        ("demo-docs-only", "benign", _pkg("d", "1.2.0"), _pkg("d", "1.2.1")),
    ]
    manifest = []
    for cid, label, old, new in pairs:
        (root / f"{cid}-old.tgz").write_bytes(old)
        (root / f"{cid}-new.tgz").write_bytes(new)
        manifest.append({"id": cid, "label": label, "old": f"{cid}-old.tgz", "new": f"{cid}-new.tgz",
                         "source": "synthetic demo"})
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("manifest", nargs="?", type=Path)
    ap.add_argument("--demo", action="store_true", help="run on synthetic, harmless pairs")
    ap.add_argument("--out", type=Path, help="write the full results as JSON")
    a = ap.parse_args(argv)
    if not a.demo and not a.manifest:
        ap.error("give a manifest or --demo")
    with tempfile.TemporaryDirectory() as tmp:
        manifest = build_demo(Path(tmp)) if a.demo else a.manifest
        res = evaluate(manifest, quarantine_on_from_policy())
    for r in res["rows"]:
        print(f"  {r['id']:32} {r['label']:9} {r.get('outcome', 'ERROR'):3} {r.get('because') or r.get('error', '')}")
    print(f"cases={res['cases']} tp={res['tp']} fp={res['fp']} tn={res['tn']} fn={res['fn']} errors={res['errors']}")
    print(f"precision={res['precision']} recall={res['recall']} f1={res['f1']} fpr={res['false_positive_rate']}")
    if a.out:
        a.out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
