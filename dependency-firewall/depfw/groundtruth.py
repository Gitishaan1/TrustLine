"""Ground-truth IDs (VM-001, VM-002, ...) from VulnMart's ground_truth.json (guide 5.4).

Workstream 1 lists every planted issue there. When one of our findings is about a
planted package (for example the internal name used for the dependency-confusion
test), the finding must carry that ID so workstream 6 can score detection
automatically.

The final file layout is owned by workstream 1, so the loader is tolerant: it
accepts a list of entries (or {"issues": [...]}) and reads the ID from "id" or
"ground_truth_id" and the package from "purl", "component", "package" or
"package_name" (a purl or a bare name). Entries without a package are skipped.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from .models import Ecosystem
from .purl import PurlError, parse_purl

log = logging.getLogger("depfw.groundtruth")

PACKAGE_KEYS = ("purl", "component", "package", "package_name")


class GroundTruth:
    def __init__(self, ids: dict[tuple, str] | None = None):
        # keys: (ecosystem, name, version), (ecosystem, name, None), ("*", lowercased name, None)
        self.ids = ids or {}

    @classmethod
    def load(cls, path: str | Path | None) -> "GroundTruth":
        if not path:
            return cls()
        p = Path(path)
        if not p.is_file():
            log.warning("ground truth file %s not found; findings will have ground_truth_id null", p)
            return cls()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            log.warning("cannot read ground truth file %s: %s", p, e)
            return cls()
        entries = data if isinstance(data, list) else (data.get("issues") or data.get("items") or [])
        ids: dict[tuple, str] = {}
        for e in entries:
            if not isinstance(e, dict):
                continue
            gid = e.get("id") or e.get("ground_truth_id")
            if not isinstance(gid, str):
                continue
            for key in PACKAGE_KEYS:
                value = e.get(key)
                if not isinstance(value, str) or not value:
                    continue
                if value.startswith("pkg:"):
                    try:
                        eco, name, version = parse_purl(value)
                    except PurlError:
                        continue
                    ids.setdefault((eco.value, name, version), gid)
                    ids.setdefault((eco.value, name, None), gid)
                else:
                    ids.setdefault(("*", value.lower(), None), gid)
        log.info("loaded %d ground-truth package keys from %s", len(ids), p)
        return cls(ids)

    def lookup(self, eco: Ecosystem, name: str, version: str | None) -> str | None:
        return (self.ids.get((eco.value, name, version))
                or self.ids.get((eco.value, name, None))
                or self.ids.get(("*", name.lower(), None)))
