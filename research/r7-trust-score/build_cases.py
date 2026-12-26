"""Build R7 evaluation cases from REAL npm registry history.

For each release under test, this script downloads the package's public metadata from
registry.npmjs.org and rebuilds the history as it looked on the day that release came out:
only versions published up to that moment, with their publisher, maintainers, install
scripts, repository link and provenance. The output is the cases.json format that
evaluate.py reads.

Malicious releases were removed from npm after each incident. npm still lists WHEN they were
published, but not their contents. For those versions we fill in only facts confirmed by
the GitHub advisory or the original GitHub issue linked in each case's `source`. Anything
we could not confirm is left empty (for example publisher = null), which can only make the
score look HEALTHIER than it really was, never worse.

Usage:
  python build_cases.py --out cases.real.json [--cache DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REGISTRY = "https://registry.npmjs.org/"

# Known incidents. `version` is the FIRST malicious version npm saw (what the firewall would
# meet first). `removed` holds confirmed facts for versions npm has since deleted.
INCIDENTS = [
    {"id": "event-stream-3.3.6", "name": "event-stream", "version": "3.3.6",
     "kind": "malicious dependency added by a new maintainer (flatmap-stream)",
     "source": "https://github.com/advisories/GHSA-mh6f-8j2x-4483 ; https://github.com/dominictarr/event-stream/issues/116",
     # issue #116: right9ctrl added flatmap-stream, bumped the version and published
     "removed": {"3.3.6": {"publisher": "right9ctrl"}}},
    {"id": "ua-parser-js-0.7.29", "name": "ua-parser-js", "version": "0.7.29",
     "kind": "maintainer account hijacked, preinstall script added",
     "source": "https://github.com/advisories/GHSA-pjwm-rvh2-c87w ; https://github.com/faisalman/ua-parser-js/issues/536",
     # account takeover: the release came from the maintainer's own (hijacked) account
     "removed": {"0.7.29": {"publisher": "faisalman",
                            "install_scripts": {"preinstall": "runs preinstall.js / preinstall.sh (issue #536)"}}}},
    {"id": "coa-2.0.3", "name": "coa", "version": "2.0.3",
     "kind": "account compromise after 3 years of inactivity, preinstall script added",
     "source": "https://github.com/advisories/GHSA-73qr-pfmq-6rp8 ; https://github.com/veged/coa/issues/99",
     "removed": {"2.0.3": {"install_scripts": {"preinstall": "start /B node compile.js & node compile.js"}}}},
    {"id": "rc-1.2.9", "name": "rc", "version": "1.2.9",
     "kind": "account compromise after 3 years of inactivity, preinstall script added",
     "source": "https://github.com/advisories/GHSA-g2q5-5433-rhrf ; https://github.com/dominictarr/rc/issues/131",
     "removed": {"1.2.9": {"install_scripts": {"preinstall": "start /B node compile.js & node compile.js"}}}},
    {"id": "node-ipc-10.1.1", "name": "node-ipc", "version": "10.1.1",
     "kind": "protestware by the real maintainer (file overwrite by geolocation), no install script",
     "source": "https://github.com/advisories/GHSA-97m3-w2cp-4xx6",
     "removed": {"10.1.1": {"publisher": "riaevangelist"}}},
    {"id": "colors-1.4.44-liberty-2", "name": "colors", "version": "1.4.44-liberty-2",
     "kind": "sabotage by the maintainer (infinite loop), no install script",
     "source": "https://www.npmjs.com/package/colors?activeTab=versions (publish time) ; https://github.com/Marak/colors.js/issues/285",
     "removed": {}},
    {"id": "faker-6.6.6", "name": "faker", "version": "6.6.6",
     "kind": "sabotage by the maintainer (package emptied), still on npm",
     "source": "https://www.npmjs.com/package/faker/v/6.6.6",
     "removed": {}},
]

# Benign set 1: the last normal release of each incident package before the attack.
BENIGN_BEFORE = {"event-stream": "3.3.4", "ua-parser-js": "0.7.28", "coa": "2.0.2", "rc": "1.2.8",
                 "node-ipc": "10.1.0", "colors": "1.4.0", "faker": "5.5.3"}

# Benign set 2: every stable release of popular packages in a fixed window.
POPULAR = ["lodash", "express", "chalk", "debug", "axios", "commander", "semver", "uuid",
           "yargs", "ws", "minimist", "dotenv", "moment", "glob", "async"]
WINDOW = ("2020-01-01T00:00:00Z", "2023-12-31T23:59:59Z")

LOOKAHEAD = timedelta(hours=1)   # the firewall scores a release about an hour after it appears


def parse_time(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch(name: str, cache: Path) -> dict:
    """Public package metadata ("packument"), cached so reruns give the same answer."""
    path = cache / f"{name.replace('/', '__')}.json"
    if not path.exists():
        req = urllib.request.Request(REGISTRY + name, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            path.write_bytes(r.read())
    return json.loads(path.read_text(encoding="utf-8"))


def names(people) -> list[str]:
    return [p.get("name") if isinstance(p, dict) else str(p) for p in (people or [])]


def repo_url(vd: dict) -> str | None:
    r = vd.get("repository")
    if isinstance(r, dict):
        return r.get("url") or None
    return r or None


def snapshot(doc: dict, version: str, removed: dict) -> tuple[list[dict], datetime]:
    """All versions published up to and including `version`, as the registry showed them then."""
    times = {v: parse_time(t) for v, t in doc["time"].items() if v not in ("created", "modified")}
    target = times[version]
    out, last_present = [], {}
    for v, t in sorted(times.items(), key=lambda x: x[1]):
        if t > target:
            break
        vd = doc.get("versions", {}).get(v)
        if vd is not None:
            entry = {"version": v, "published": iso(t),
                     "publisher": (vd.get("_npmUser") or {}).get("name"),
                     "maintainers": names(vd.get("maintainers")),
                     "install_scripts": {k: s for k, s in (vd.get("scripts") or {}).items()
                                         if k in ("preinstall", "install", "postinstall")},
                     "repository": repo_url(vd),
                     "has_provenance": bool((vd.get("dist") or {}).get("attestations"))}
            last_present = entry
        else:
            # Removed from npm: keep the publish time; assume the same maintainers and repository
            # as the release before (same package.json); add only confirmed facts.
            entry = {"version": v, "published": iso(t), "publisher": None,
                     "maintainers": last_present.get("maintainers", []), "install_scripts": {},
                     "repository": last_present.get("repository"), "has_provenance": False,
                     "reconstructed": True}
            entry.update(removed.get(v, {}))
        out.append(entry)
    return out, target


def case(doc: dict, cid: str, version: str, label: str, source: str, removed: dict, kind: str) -> dict:
    versions, published = snapshot(doc, version, removed)
    return {"id": cid, "label": label, "kind": kind, "source": source, "ecosystem": "npm",
            "name": doc["name"], "version": version, "evaluated_at": iso(published + LOOKAHEAD),
            "versions": versions}


def build(cache: Path) -> list[dict]:
    cases = []
    for inc in INCIDENTS:
        doc = fetch(inc["name"], cache)
        cases.append(case(doc, inc["id"], inc["version"], "malicious", inc["source"], inc["removed"], inc["kind"]))
        before = BENIGN_BEFORE[inc["name"]]
        cases.append(case(doc, f"{inc['name']}-{before}", before, "benign",
                          f"https://www.npmjs.com/package/{inc['name']}/v/{before}", {},
                          "last normal release before the incident"))
    lo, hi = (parse_time(x) for x in WINDOW)
    for name in POPULAR:
        doc = fetch(name, cache)
        for v, t in doc["time"].items():
            if v in ("created", "modified") or "-" in v or v not in doc.get("versions", {}):
                continue
            if lo <= parse_time(t) <= hi:
                cases.append(case(doc, f"{name}-{v}", v, "benign",
                                  f"https://www.npmjs.com/package/{name}/v/{v}", {},
                                  "stable release of a popular package"))
    return cases


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cache", type=Path, default=Path(__file__).resolve().parent / ".cache")
    a = ap.parse_args(argv)
    a.cache.mkdir(parents=True, exist_ok=True)
    cases = build(a.cache)
    a.out.write_text(json.dumps(cases, indent=1), encoding="utf-8")
    mal = sum(c["label"] == "malicious" for c in cases)
    print(f"wrote {len(cases)} cases ({mal} malicious, {len(cases) - mal} benign) to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
