"""Download the R1 BENIGN set: consecutive real releases of popular packages.

For each package in depfw's popular lists, take the last few stable releases, download each
archive from the public registry, check it against the hash the registry publishes, and write
a manifest of (previous version, next version) pairs labelled "benign" for evaluate.py.

Archives are only read by the scanner (in memory); nothing is installed or executed.
PyPI: the sdist (.tar.gz) is used when there is one, because setup.py lives there; otherwise
the pure-Python wheel. Both versions of a pair always use the same archive type.

Usage:
  python fetch_benign.py OUT_DIR [--npm 40] [--pypi 30] [--pairs 3]
  python evaluate.py OUT_DIR/manifest.json --out results.benign.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parents[2] / "dependency-firewall" / "depfw" / "data"
MAX_BYTES = 40 * 1024 * 1024        # skip huge archives (for example numpy sdists)


def popular(file: str, n: int) -> list[str]:
    lines = (DATA / file).read_text(encoding="utf-8").splitlines()
    return [x.strip() for x in lines if x.strip() and not x.startswith("#")][:n]


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "trustline-r1-eval"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def stable(v: str) -> bool:
    return all(ch.isdigit() or ch == "." for ch in v)


def version_key(v: str):
    return tuple(int(p) for p in v.split("."))


def npm_files(name: str, count: int) -> list[tuple[str, str, str, callable]]:
    doc = json.loads(get(f"https://registry.npmjs.org/{name}"))
    vs = [v for v in doc.get("versions", {}) if stable(v)]
    vs = sorted(vs, key=lambda v: doc["time"].get(v, ""))[-count:]   # by publish time, like depfw sees them
    out = []
    for v in vs:
        dist = doc["versions"][v]["dist"]
        algo, _, want = (dist.get("integrity") or "").partition("-")
        def check(data, algo=algo, want=want, sha1=dist.get("shasum")):
            if algo in ("sha512", "sha256", "sha384"):
                return base64.b64encode(hashlib.new(algo, data).digest()).decode() == want
            return hashlib.sha1(data).hexdigest() == sha1
        out.append((v, dist["tarball"], dist["tarball"].rsplit("/", 1)[-1], check))
    return out


def pypi_files(name: str, count: int) -> list[tuple[str, str, str, callable]]:
    doc = json.loads(get(f"https://pypi.org/pypi/{name}/json"))
    vs = sorted((v for v, files in doc["releases"].items() if stable(v) and files), key=version_key)[-count:]
    picks = []
    for v in vs:
        files = [f for f in doc["releases"][v] if not f.get("yanked")]
        sdist = [f for f in files if f["packagetype"] == "sdist" and f["filename"].endswith(".tar.gz")]
        wheel = [f for f in files if f["filename"].endswith("-none-any.whl")]
        picks.append((v, sdist[0] if sdist else None, wheel[0] if wheel else None))
    kind = 1 if all(s for _, s, _ in picks) else 2 if all(w for _, _, w in picks) else None
    if kind is None:
        return []
    out = []
    for v, *f in picks:
        f = f[kind - 1]
        out.append((v, f["url"], f["filename"],
                    lambda data, h=f["digests"]["sha256"]: hashlib.sha256(data).hexdigest() == h))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", type=Path)
    ap.add_argument("--npm", type=int, default=40)
    ap.add_argument("--pypi", type=int, default=30)
    ap.add_argument("--pairs", type=int, default=3, help="consecutive pairs per package")
    a = ap.parse_args(argv)
    (a.out / "pairs").mkdir(parents=True, exist_ok=True)

    jobs = [("npm", n, npm_files) for n in popular("popular_npm.txt", a.npm)] + \
           [("pypi", n, pypi_files) for n in popular("popular_pypi.txt", a.pypi)]
    manifest, skipped = [], []
    for eco, name, lister in jobs:
        try:
            files = lister(name, a.pairs + 1)
        except Exception as e:          # network or registry error: note it and carry on
            skipped.append(f"{eco}/{name}: {e}")
            continue
        if len(files) < 2:
            skipped.append(f"{eco}/{name}: not enough comparable releases")
            continue
        paths = []
        for v, url, filename, check in files:
            dest = a.out / "pairs" / eco / name.replace("/", "__") / filename
            if not dest.exists():
                data = get(url)
                if len(data) > MAX_BYTES:
                    skipped.append(f"{eco}/{name}@{v}: archive larger than {MAX_BYTES >> 20} MB")
                    paths = None
                    break
                if not check(data):
                    skipped.append(f"{eco}/{name}@{v}: hash mismatch, not used")
                    paths = None
                    break
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
            paths.append((v, dest.relative_to(a.out).as_posix(), url))
        if not paths:
            continue
        for (v0, p0, _), (v1, p1, url1) in zip(paths, paths[1:]):
            manifest.append({"id": f"{eco}-{name}-{v0}-to-{v1}", "label": "benign",
                             "old": p0, "new": p1, "source": url1})
        print(f"{eco}/{name}: {len(paths) - 1} pairs")

    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    (a.out / "skipped.txt").write_text("\n".join(skipped) + "\n", encoding="utf-8")
    print(f"{len(manifest)} benign pairs; {len(skipped)} skipped (see skipped.txt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
