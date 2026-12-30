"""The runner: runs one attack and decides what happened.

Order of events for one run:
    1. safety check (is this the lab?)
    2. send attack_run "started" event
    3. setup -> run (the attack)           [errors are caught and recorded]
    4. check whether the payload effect happened (marker file / beacon)
    5. wait for a defender to report something (detection polling)
    6. cleanup (always)
    7. classify, save, send attack_run "finished" event
"""
from __future__ import annotations

import importlib
import json
import traceback
import uuid

from . import events, results, safety
from .attack_base import AttackBase, AttackResult, Context
from .card import Card
from .config import Config

OUTCOMES = ("prevented", "detected", "missed", "errored")


def classify(mode: str, errored: bool, attempted: bool, effect_occurred: bool, alert_seen: bool) -> str:
    """The one place that decides the outcome.

    errored    the attack itself failed, so the run does not count
    prevented  the payload never ran (a control stopped it)
    detected   the payload ran (or partly ran) but a defender raised an alert
    missed     the payload ran and nobody noticed
    """
    if errored or not attempted:
        return "errored"
    if mode == "baseline" and not effect_occurred:
        # No defence was supposed to be in the way, so the attack is broken.
        return "errored"
    if not effect_occurred:
        return "prevented"
    return "detected" if alert_seen else "missed"


def load_attack(card: Card) -> AttackBase:
    module = importlib.import_module(f"attacks.{card.module}")
    attack_cls = getattr(module, "Attack", None)
    if attack_cls is None:
        raise ImportError(f"attacks/{card.module}.py must define a class named Attack")
    return attack_cls()


def _effect_occurred(ctx: Context) -> tuple:
    """Check the two pieces of evidence. Returns (occurred, marker, beacon_count)."""
    marker = ctx.marker_path.exists()
    url = f"{ctx.cfg.listener_url}/beacons?attack={ctx.attack_id}&run={ctx.run_id}"
    resp = ctx.http("GET", url, timeout=5)
    if resp.status != 200:
        raise OSError(f"listener answered HTTP {resp.status}")
    beacon_count = len(resp.json().get("beacons", []))
    return (marker or beacon_count > 0), marker, beacon_count


def run_attack(card: Card, cfg: Config, mode: str = "protected", params: dict | None = None,
               timeout: int | None = None) -> dict:
    if mode not in ("baseline", "protected"):
        raise ValueError("mode must be 'baseline' or 'protected'")
    safety.require_lab(cfg)

    params = params or {}
    run_id = str(uuid.uuid4())
    ctx = Context(card, cfg, run_id, mode, params)
    client = events.EventClient(cfg)
    attack = load_attack(card)
    subject = f"{card.id}:{run_id}"
    base_payload = {"attack_id": card.id, "run_id": run_id, "mode": mode,
                    "ground_truth_id": card.ground_truth_id}

    # Is a "prevented" result trustworthy? Only if baseline worked before.
    baseline_known = results.has_baseline_success(cfg, card.id)

    started_at = events.utc_now()
    client.send(events.make_envelope("attack_run", "attack", subject, {**base_payload, "status": "started"}))

    errored, error_text, attack_result = False, None, None
    t_attack = None
    ctx.marker_path.unlink(missing_ok=True)      # remove stale evidence from earlier runs

    try:
        attack.setup(ctx)
        t_attack = events.utc_now()
        attack_result = attack.run(ctx)
        if not isinstance(attack_result, AttackResult):
            raise TypeError("run() must return an AttackResult")
    except Exception as exc:                      # noqa: BLE001  (record any failure)
        errored = True
        error_text = f"{type(exc).__name__}: {exc}"
        ctx.note(traceback.format_exc(limit=3))

    effect = marker = False
    beacon_count = 0
    if not errored:
        try:
            effect, marker, beacon_count = _effect_occurred(ctx)
        except (OSError, ValueError, safety.SafetyViolation) as exc:
            errored = True
            error_text = f"cannot read the payload evidence: {exc}"

    if attack_result and attack_result.effect:       # attack observed its own success (no payload code)
        effect = True
    alert_event, source_ok = None, True
    if not errored:
        wait = timeout if timeout is not None else card.detection["timeout_seconds"]
        alert_event, source_ok = events.poll_for_detection(
            client, card.detection, ctx.placeholders, t_attack, wait, cfg.poll_interval)
        if effect and alert_event is None and not source_ok:
            # The payload ran, but we could not ask the control plane whether anyone noticed.
            # Calling this "missed" would be a guess, so the run does not count.
            errored = True
            error_text = "control plane unreachable: cannot tell 'detected' from 'missed'"

    # Cleanup always runs.
    try:
        attack.cleanup(ctx)
    except Exception as exc:                      # noqa: BLE001
        ctx.note(f"cleanup problem: {type(exc).__name__}: {exc}")
    ctx.marker_path.unlink(missing_ok=True)

    attempted = bool(attack_result and attack_result.attempted)
    alert_seen = alert_event is not None
    outcome = classify(mode, errored, attempted, effect, alert_seen)

    time_to_detect = None
    if alert_event is not None and t_attack is not None:
        # Timestamps have whole-second precision, so this is accurate to about one second.
        delta = events.parse_iso(alert_event["timestamp"]) - t_attack.replace(microsecond=0)
        time_to_detect = max(0.0, delta.total_seconds())

    finished_at = events.utc_now()
    result = {
        "run_id": run_id, "attack_id": card.id, "name": card.name, "mode": mode,
        "params": params, "outcome": outcome,
        "effect_occurred": effect, "marker_found": marker, "beacons": beacon_count,
        "effect_note": attack_result.effect_note if attack_result else None,
        "alert_seen": alert_seen,
        "alert_event": alert_event,
        "time_to_detect_seconds": time_to_detect,
        "prevention_verified": (baseline_known if outcome == "prevented" else None),
        "blocked_by": attack_result.blocked_by if attack_result else None,
        "observations": attack_result.observations if attack_result else {},
        "error": error_text, "notes": ctx.notes,
        "ground_truth_id": card.ground_truth_id,
        "started_at": events.iso(started_at), "finished_at": events.iso(finished_at),
    }
    results.save_result(cfg, result)
    client.send(events.make_envelope("attack_run", "attack", subject, {
        **base_payload, "status": "finished", "outcome": outcome,
        "effect_occurred": effect, "alert_seen": alert_seen,
        "time_to_detect_seconds": time_to_detect,
        "prevention_verified": result["prevention_verified"],
    }))
    return result


def describe(result: dict) -> str:
    text = f"{result['attack_id']} [{result['mode']}] -> {result['outcome'].upper()}"
    if result["outcome"] == "prevented" and not result["prevention_verified"]:
        text += "  (unverified: no successful baseline run recorded yet)"
    if result["time_to_detect_seconds"] is not None:
        text += f"  (detected after {result['time_to_detect_seconds']} s)"
    if result["error"]:
        text += f"\n    error: {result['error']}"
    return text