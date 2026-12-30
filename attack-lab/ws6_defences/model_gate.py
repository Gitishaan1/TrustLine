"""The protected way to load a model: scan first, load only if the scan is clean.

    from ws6_defences.model_gate import safe_load
    model = safe_load("model.pkl", cfg)       # raises ModelBlocked if the file is dangerous

When a file is blocked, a finding event is sent to the control plane, so the dashboard shows it.
"""
from __future__ import annotations

import os
import pickle
import uuid

from framework import events
from framework.config import Config

from .model_scanner import ScanResult, scan_file


class ModelBlocked(Exception):
    def __init__(self, result: ScanResult, path: str):
        super().__init__(f"model {os.path.basename(path)} blocked: {result.summary()}")
        self.result = result
        self.path = path


def build_finding(result: ScanResult, path: str) -> dict:
    """A finding in the common format (team guide 5.5)."""
    name = os.path.basename(path)
    return {
        "schema_version": "1.0", "id": str(uuid.uuid4()), "source": "ws6-model-scanner", "workstream": 6,
        "type": "malicious-package", "severity": "critical",
        "title": f"Dangerous code inside model file {name}",
        "description": f"Model file {name} asks to run: {result.summary()}",
        "component": f"model:{name}", "artifact": f"sha256:{result.sha256}", "repo": None, "commit": None,
        "location": {"file": name, "line": None}, "cve": [], "evidence_ref": None,
        "detected_at": events.iso(events.utc_now()), "ground_truth_id": None,
    }


def safe_load(path: str, cfg: Config, strict: bool = False):
    result = scan_file(path, strict)
    if result.blocked:
        finding = build_finding(result, path)
        envelope = events.make_envelope("finding", "artifact", finding["artifact"], finding,
                                        producer="ws6-model-scanner")
        events.EventClient(cfg).send(envelope)
        raise ModelBlocked(result, path)
    with open(path, "rb") as fh:
        return pickle.load(fh)      # only reached for files that passed the scan