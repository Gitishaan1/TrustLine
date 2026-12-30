"""Where results live.

results/runs.jsonl      one JSON line per finished run (the master record)
results/runs/<id>.json  the same run as a readable file
results/summary.csv     produced by `run_attack.py export`, ready for charts
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from .config import Config

CSV_COLUMNS = [
    "run_id", "attack_id", "mode", "outcome", "effect_occurred", "alert_seen",
    "prevention_verified", "time_to_detect_seconds", "started_at", "finished_at",
    "ground_truth_id", "blocked_by", "error", "notes",
]


def save_result(cfg: Config, result: dict) -> Path:
    runs_dir = cfg.results_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    path = runs_dir / f"{result['attack_id']}_{result['run_id']}.json"
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    with open(cfg.results_dir / "runs.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(result) + "\n")
    return path


def load_results(cfg: Config) -> list:
    path = cfg.results_dir / "runs.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def has_baseline_success(cfg: Config, attack_id: str) -> bool:
    """Did this attack ever work against an unprotected target?

    A "prevented" result only means something if the attack is known to work when
    there is NO defence. Otherwise it may simply be broken.
    """
    return any(
        r["attack_id"] == attack_id and r["mode"] == "baseline"
        and r["effect_occurred"] and r["outcome"] != "errored"
        for r in load_results(cfg)
    )


def export_csv(cfg: Config, out_path) -> int:
    rows = load_results(cfg)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            r = dict(r)
            r["notes"] = " | ".join(r.get("notes", []))
            writer.writerow(r)
    return len(rows)


def summary(cfg: Config) -> dict:
    """Counts of outcomes per attack and mode, for printing."""
    table = defaultdict(Counter)
    for r in load_results(cfg):
        table[(r["attack_id"], r["mode"])][r["outcome"]] += 1
    return {key: dict(counts) for key, counts in sorted(table.items())}
