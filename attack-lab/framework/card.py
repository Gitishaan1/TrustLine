"""Attack cards: the attack described as data.

A card is a YAML file in cards/. The runner reads it to know which Python module
to run, how to recognise a detection, and how long to wait. Validation happens
when the card is loaded, so a typo fails immediately instead of in the middle of
a run.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ID_RE = re.compile(r"^A\d{2}$")
THREAT_RE = re.compile(r"^T-\d{3}$")
MODULE_RE = re.compile(r"^[a-z0-9_]+$")
MATCH_KEYS = {"producer_prefix", "subject_contains", "payload_contains", "payload_exclude"}


class CardError(Exception):
    pass


@dataclass
class Card:
    id: str
    name: str
    stage: str
    threats: list
    module: str
    payload: str
    expected: dict
    detection: dict
    success_criteria: str
    preconditions: list = field(default_factory=list)
    references: list = field(default_factory=list)
    ground_truth_id: str | None = None
    difficulty: str | None = None


def validate(data: dict) -> list:
    """Return a list of problems (empty list = card is valid)."""
    errors = []
    if not isinstance(data, dict):
        return ["card is not a mapping"]

    for key in ("id", "name", "stage", "module", "payload", "success_criteria"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            errors.append(f"'{key}' is required and must be text")

    if isinstance(data.get("id"), str) and not ID_RE.match(data["id"]):
        errors.append("'id' must look like A07")
    if isinstance(data.get("module"), str) and not MODULE_RE.match(data["module"]):
        errors.append("'module' may only contain lowercase letters, digits and underscores")

    threats = data.get("threats")
    if not isinstance(threats, list) or not threats:
        errors.append("'threats' must be a non-empty list of STRIDE IDs such as T-011")
    else:
        for t in threats:
            if not isinstance(t, str) or not THREAT_RE.match(t):
                errors.append(f"threat '{t}' must look like T-011")

    expected = data.get("expected")
    if not isinstance(expected, dict):
        errors.append("'expected' must contain prevent, detect and respond lists")
    else:
        for key in ("prevent", "detect", "respond"):
            if not isinstance(expected.get(key), list):
                errors.append(f"'expected.{key}' must be a list")

    detection = data.get("detection")
    if not isinstance(detection, dict):
        errors.append("'detection' is required")
    else:
        types = detection.get("event_types")
        if not isinstance(types, list) or not types or not all(isinstance(t, str) for t in types):
            errors.append("'detection.event_types' must be a non-empty list of event types")
        timeout = detection.get("timeout_seconds")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            errors.append("'detection.timeout_seconds' must be a positive whole number")
        match = detection.get("match", {})
        if not isinstance(match, dict) or (set(match) - MATCH_KEYS):
            errors.append(f"'detection.match' may only use: {sorted(MATCH_KEYS)}")
        elif match and not (set(match) & {"producer_prefix", "subject_contains", "payload_contains"}):
            errors.append("'detection.match' needs at least one of producer_prefix, subject_contains, payload_contains")
        elif not match and detection.get("allow_broad_match") is not True:
            # Without a match rule ANY event of that type would count as a detection,
            # which would make results look better than they are.
            errors.append("'detection.match' is empty: add a rule, or set allow_broad_match: true on purpose")
    return errors


def load_card(path) -> Card:
    path = Path(path)
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    problems = validate(data)
    if problems:
        raise CardError(f"{path.name}: " + "; ".join(problems))
    return Card(
        id=data["id"], name=data["name"], stage=data["stage"], threats=data["threats"],
        module=data["module"], payload=data["payload"], expected=data["expected"],
        detection=data["detection"], success_criteria=data["success_criteria"],
        preconditions=data.get("preconditions", []), references=data.get("references", []),
        ground_truth_id=data.get("ground_truth_id"), difficulty=data.get("difficulty"),
    )


def load_all_cards(cards_dir) -> dict:
    """Load every card except files whose name starts with an underscore."""
    cards = {}
    for path in sorted(Path(cards_dir).glob("*.yaml")):
        if path.name.startswith("_"):
            continue
        card = load_card(path)
        if card.id in cards:
            raise CardError(f"duplicate card ID {card.id}")
        cards[card.id] = card
    return cards
