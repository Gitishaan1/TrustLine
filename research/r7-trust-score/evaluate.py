"""R7 evaluation: does the trust score separate compromised releases from normal ones?

Each case is a snapshot of a package's registry metadata AS IT LOOKED when the version under
test was published (taken from public incident write-ups and registry history), plus a label.
The score is computed with depfw's own code (depfw/trust.py), with the clock set to the
snapshot time, so the result is what depfw would have said on that day.

Cases file: a JSON list.
  [{"id": "...", "label": "malicious" | "benign", "source": "URL of the write-up / registry page",
    "ecosystem": "npm" | "pypi" | "go", "name": "...", "version": "version under test",
    "evaluated_at": "2021-10-22T12:00:00Z",
    "versions": [{"version": "...", "published": "ISO time", "publisher": "account",
                  "maintainers": ["..."], "install_scripts": {"postinstall": "..."},
                  "repository": "https://...", "has_provenance": false, "only_sdist": false}]}]

Usage:
  python evaluate.py cases.json [--out results.json]
  python evaluate.py --demo           # runs cases.example.json (synthetic cases)
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "dependency-firewall"))

from depfw import trust  # noqa: E402
from depfw.models import Ecosystem, PackageMeta, VersionMeta  # noqa: E402

QUARANTINE_BELOW, BLOCK_BELOW = 50, 20      # the thresholds in policy.yaml
THRESHOLDS = (20, 40, 50, 60, 80)


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def to_meta(case: dict) -> PackageMeta:
    eco = Ecosystem(case["ecosystem"])
    versions = {}
    for v in case["versions"]:
        versions[v["version"]] = VersionMeta(
            version=v["version"], published=_time(v.get("published")), publisher=v.get("publisher"),
            maintainers=v.get("maintainers", []), install_scripts=v.get("install_scripts", {}),
            has_provenance=v.get("has_provenance", False), repository=v.get("repository"),
            only_sdist=v.get("only_sdist", False))
    return PackageMeta(eco, case["name"], versions)


def evaluate(cases: list[dict]) -> dict:
    rows = []
    for c in cases:
        score, breakdown = trust.score(to_meta(c), c["version"], now=_time(c["evaluated_at"]))
        rows.append({"id": c["id"], "label": c["label"], "score": score, "grade": trust.grade(score),
                     "deductions": [f"{b['signal']} {b['points']:+d}" for b in breakdown], "source": c.get("source")})
    mal = [r["score"] for r in rows if r["label"] == "malicious"]
    ben = [r["score"] for r in rows if r["label"] == "benign"]
    at = {}
    for t in THRESHOLDS:   # "flagged" = score below t
        at[t] = {"detected": sum(s < t for s in mal), "of_malicious": len(mal),
                 "false_alarms": sum(s < t for s in ben), "of_benign": len(ben)}
    return {"cases": len(rows),
            "mean_malicious": round(sum(mal) / len(mal), 1) if mal else None,
            "mean_benign": round(sum(ben) / len(ben), 1) if ben else None,
            "below_threshold": at, "rows": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cases", nargs="?", type=Path)
    ap.add_argument("--demo", action="store_true", help="run cases.example.json (synthetic)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    path = HERE / "cases.example.json" if a.demo else a.cases
    if not path:
        ap.error("give a cases file or --demo")
    res = evaluate(json.loads(path.read_text(encoding="utf-8")))
    for r in res["rows"]:
        print(f"  {r['id']:36} {r['label']:9} score={r['score']:3} ({r['grade']})  {', '.join(r['deductions'])}")
    print(f"cases={res['cases']} mean malicious={res['mean_malicious']} mean benign={res['mean_benign']}")
    for t, v in res["below_threshold"].items():
        mark = "  <- quarantine threshold" if t == QUARANTINE_BELOW else ""
        print(f"  score < {t:3}: detected {v['detected']}/{v['of_malicious']}, "
              f"false alarms {v['false_alarms']}/{v['of_benign']}{mark}")
    if a.out:
        a.out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
