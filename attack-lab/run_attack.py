#!/usr/bin/env python3
"""Command line for the attack lab.

    python run_attack.py list                              show all cards
    python run_attack.py validate                          check every card file
    python run_attack.py run A00 --mode baseline           run one attack
    python run_attack.py run A00 --param simulate=detect   pass a setting to the attack
    python run_attack.py summary                           outcomes per attack and mode
    python run_attack.py export --out results/summary.csv  write a CSV for charts
    python run_attack.py flush-outbox                      resend events saved while the API was down

Always set TRUSTLINE_LAB=1 first (it is your confirmation that you are in the lab).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from framework import events, results, runner  # noqa: E402
from framework.card import CardError, load_all_cards  # noqa: E402
from framework.config import load_config  # noqa: E402
from framework.safety import SafetyViolation  # noqa: E402


def parse_params(items) -> dict:
    params = {}
    for item in items or []:
        if "=" not in item:
            raise SystemExit(f"--param must look like key=value, got '{item}'")
        key, value = item.split("=", 1)
        params[key] = value
    return params


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="TrustLine attack lab (WS6)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list")
    sub.add_parser("validate")
    p_run = sub.add_parser("run")
    p_run.add_argument("attack_id")
    p_run.add_argument("--mode", choices=["baseline", "protected"], default="protected")
    p_run.add_argument("--param", action="append", help="key=value passed to the attack")
    p_run.add_argument("--timeout", type=int, help="seconds to wait for a detection")
    sub.add_parser("summary")
    p_exp = sub.add_parser("export")
    p_exp.add_argument("--out", default="results/summary.csv")
    sub.add_parser("flush-outbox")
    args = parser.parse_args(argv)

    cfg = load_config()
    try:
        cards = load_all_cards(HERE / "cards")
    except CardError as exc:
        print(f"CARD ERROR: {exc}")
        return 2

    if args.command == "list":
        for card in cards.values():
            ready = "ready" if (HERE / "attacks" / f"{card.module}.py").exists() else "todo "
            print(f"{card.id}  {ready}  {card.stage:<15} {card.name}")
        return 0
    if args.command == "validate":
        print(f"{len(cards)} cards are valid")
        return 0
    if args.command == "summary":
        for (attack_id, mode), counts in results.summary(cfg).items():
            print(f"{attack_id} {mode:<9} {counts}")
        return 0
    if args.command == "export":
        count = results.export_csv(cfg, args.out)
        print(f"wrote {count} runs to {args.out}")
        return 0
    if args.command == "flush-outbox":
        delivered, waiting = events.EventClient(cfg).flush_outbox()
        print(f"delivered {delivered}, still waiting {waiting}")
        return 0

    # command == "run"
    card = cards.get(args.attack_id)
    if card is None:
        print(f"unknown attack '{args.attack_id}'. Known: {', '.join(cards)}")
        return 2
    try:
        result = runner.run_attack(card, cfg, mode=args.mode, params=parse_params(args.param),
                                   timeout=args.timeout)
    except SafetyViolation as exc:
        print(f"SAFETY GUARD: {exc}")
        return 3
    print(runner.describe(result))
    return 0 if result["outcome"] != "errored" else 1


if __name__ == "__main__":
    sys.exit(main())
